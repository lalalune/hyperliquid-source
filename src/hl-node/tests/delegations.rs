//! RE-012 #11361. The #115 delegations list, separately from the delegator totals.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use hl_node::engine::{NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use node115_staking::delegation::UserDelegation;
use node115_staking::jailing::JailingTime;

type Engine = Arc<RwLock<NodeEngine>>;
const OWNER: [u8; 20] = [7; 20];

fn token(name: &str, wei_decimals: u8) -> SpotTokenSpec {
    SpotTokenSpec {
        name: name.into(),
        sz_decimals: 0,
        wei_decimals,
    }
}

fn check_query(engine: &Engine, kind: &str, owner: [u8; 20], expected: &str) {
    let query = format!(r#"{{"type":"{kind}","user":"{}"}}"#, format_hex_20(&owner));
    let server = LocalHttpServer::start(
        Arc::clone(engine),
        HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        },
    )
    .unwrap();
    let reply = http_post(server.local_addr(), "/info", &query).unwrap();
    server.stop();
    assert_eq!(reply.status_code, 200, "{}", reply.body);
    assert_eq!(reply.body, expected);
}

fn check(engine: &Engine, owner: [u8; 20], expected: &str) {
    check_query(engine, "delegations", owner, expected)
}

#[test]
fn per_user_rows_follow_validator_bytes_and_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("hl-delegations-{}", std::process::id()));
    let mut state = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    state.register_spot_token(token("USDC", 8));
    state.credit_staking_balance(OWNER, 999);
    // Cross 64 entries and vary only the last byte, including 0x7f and 0x80.
    let mut low = [0xab; 20];
    low[19] = 0x7f;
    let mut rows = std::collections::BTreeMap::new();
    for i in (96..=160u8).rev() {
        let mut validator = low;
        validator[19] = i;
        rows.insert(
            validator,
            UserDelegation {
                amount: u64::from(i) * 1_000,
                locked_until: JailingTime::new(JailingTime::EPOCH.major + 1, 2, 345_999_999),
            },
        );
    }
    let large = UserDelegation {
        amount: u64::MAX,
        locked_until: JailingTime::new(JailingTime::EPOCH.major - 1, 86_399, 999_999_999),
    };
    state.delegations_mut().user_delegations.insert(OWNER, rows);
    state
        .delegations_mut()
        .user_delegations
        .insert([8; 20], [(low, large)].into());
    let engine = Arc::new(RwLock::new(state));
    check(&engine, OWNER, "[]"); // No HYPE yet, even with 65 rows.
    engine
        .write()
        .unwrap()
        .register_spot_token(token("HYPE", 3));
    check(&engine, [9; 20], "[]");
    let prefix = "ab".repeat(19);
    let expected = (96..=160).map(|i| {
        format!(r#"{{"validator":"0x{prefix}{i:02x}","amount":"{i}.0","lockedUntilTimestamp":86402345}}"#)
    }).collect::<Vec<_>>().join(",");
    let expected = format!("[{expected}]");
    check(&engine, OWNER, &expected);
    check(
        &engine,
        [8; 20],
        r#"[{"validator":"0xababababababababababababababababababab7f","amount":"18446744073709552.0","lockedUntilTimestamp":0}]"#,
    );
    engine.write().unwrap().persist_checkpoint().unwrap();
    drop(engine);
    let restored = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    check(&Arc::new(RwLock::new(restored)), OWNER, &expected);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn scale_25_rounds_above_the_half_step_for_the_list_and_total() {
    let dir = std::env::temp_dir().join(format!("hl-delegation-scale-{}", std::process::id()));
    let mut state = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    state.register_spot_token(token("HYPE", 25));
    // The binary64 at 0x7cac30 is a step smaller than the literal 1e25.
    let row = UserDelegation {
        amount: 500_000_000_000_000,
        locked_until: JailingTime::new(739_252, 0, 0),
    };
    state
        .delegations_mut()
        .user_delegations
        .insert(OWNER, [([0; 20], row)].into());
    let engine = Arc::new(RwLock::new(state));
    check(
        &engine,
        OWNER,
        r#"[{"validator":"0x0000000000000000000000000000000000000000","amount":"0.0000000001","lockedUntilTimestamp":1735689600000}]"#,
    );
    check_query(
        &engine,
        "delegatorSummary",
        OWNER,
        r#"{"delegated":"0.0000000001","undelegated":"0.0","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}"#,
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn testnet_delegation_expires_across_midnight_and_disappears_on_withdrawal() {
    use node115_staking::delegation::{
        ActiveValidatorStake, StakingChain, ValidatorDelegationInfo,
    };
    let dir = std::env::temp_dir().join(format!("hl-delegation-lock-{}", std::process::id()));
    let mut state = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    state.register_spot_token(token("HYPE", 8));
    let validator = [0x1f; 20];
    let now = JailingTime::new(739_252, 86_399, 456_789_101);
    {
        let mut ledger = state.delegations_mut();
        ledger.active_stakes.insert(
            validator,
            ActiveValidatorStake {
                current_stake: 0,
                epoch_min_stake: 0,
            },
        );
        ledger.validators.insert(
            validator,
            ValidatorDelegationInfo {
                profile_disabled: false,
                delegations_disabled: false,
                registered_at: JailingTime::EPOCH,
            },
        );
        ledger.current_epoch = Some(1);
        ledger.native_token_exists = true;
        ledger.user_balances.insert(OWNER, 60);
        ledger
            .handle_token_delegate(StakingChain::Testnet, now, OWNER, validator, 60, 0)
            .unwrap();
    }
    let engine = Arc::new(RwLock::new(state));
    // 2025-01-01 23:59:59.456789101 UTC plus the 120-second lock.
    check(
        &engine,
        OWNER,
        r#"[{"validator":"0x1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","amount":"0.0000006","lockedUntilTimestamp":1735776119456}]"#,
    );
    engine
        .write()
        .unwrap()
        .delegations_mut()
        .handle_token_delegate(
            StakingChain::Testnet,
            now.add_seconds(120),
            OWNER,
            validator,
            60,
            1,
        )
        .unwrap();
    check(&engine, OWNER, "[]");
    std::fs::remove_dir_all(dir).unwrap();
}
