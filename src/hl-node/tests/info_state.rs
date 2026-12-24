//! `/info` may only answer 200 from state that the engine holds.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::spot_state;

#[test]
fn requests_without_backing_state_fail_instead_of_reporting_zero() {
    let dir = std::env::temp_dir().join(format!("hl-info-state-{}", std::process::id()));
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    engine.credit_staking_balance([7; 20], 1_000);
    let engine = Arc::new(RwLock::new(engine));
    let server = LocalHttpServer::start(
        Arc::clone(&engine),
        HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        },
    )
    .unwrap();
    let send = |body: &str| http_post(server.local_addr(), "/info", body).unwrap();
    let address = "07".repeat(20);
    let ask = |name: &str| {
        send(&format!(r#"{{"type":"{name}","user":"0x{address}","builder":"0x{address}"}}"#))
    };

    // These replied with empty or zero values before. Remove a name here only
    // when the engine holds the state that its reply reports.
    for name in ["allPerpMetas", "clearinghouseState", "meta", "perpDexs", "userFees", "webData2", "webData3"] {
        let reply = ask(name);
        assert_eq!(reply.status_code, 500, "{name}: {}", reply.body);
        assert_eq!(reply.body, format!(r#"{{"error":"{name} requires state that is not loaded"}}"#));
    }
    for (name, without_user) in [("webData2", 500), ("webData3", 422)] {
        assert_eq!(send(&format!(r#"{{"type":"{name}"}}"#)).status_code, without_user, "{name}");
        assert_eq!(send(&format!(r#"{{"type":"{name}","user":"0x07"}}"#)).status_code, 422);
    }
    let of_user = [
        "approvedBuilders",
        "delegations",
        "delegatorSummary",
        "frontendOpenOrders",
        "maxBuilderFee",
        "openOrders",
        "spotClearinghouseState",
    ];
    assert_eq!(ask("delegations").body, "[]");
    // No native token at +0x80, even though the local staking ledger has a balance.
    assert_eq!(
        ask("delegatorSummary").body,
        r#"{"delegated":"0.0","undelegated":"0.0","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}"#
    );
    for name in of_user {
        assert_eq!(ask(name).status_code, 200, "{name}");
        assert_eq!(send(&format!(r#"{{"type":"{name}"}}"#)).status_code, 422, "{name}");
        assert_eq!(send(&format!(r#"{{"type":"{name}","user":"0x07"}}"#)).status_code, 422);
    }

    assert_eq!(ask("approvedBuilders").body, "[]");
    {
        let mut state = engine.write().unwrap();
        state.approve_builder_fee([7; 20], [0xfe; 20], 12);
        state.approve_builder_fee([8; 20], [0x33; 20], 23);
        state.approve_builder_fee([7; 20], [0x0a; 20], 34);
    }
    assert_eq!(
        ask("approvedBuilders").body,
        format!(r#"["0x{}","0x{}"]"#, "0a".repeat(20), "fe".repeat(20))
    );
    engine.write().unwrap().approve_builder_fee([7; 20], [0x0a; 20], 0);
    assert_eq!(ask("approvedBuilders").body, format!(r#"["0x{}"]"#, "fe".repeat(20)));

    // The fee is a bare number, and 0 for a builder without an approval.
    let fee = |builder: &str| {
        let builder = builder.repeat(20);
        let user = "07".repeat(20);
        send(&format!(r#"{{"type":"maxBuilderFee","user":"0x{user}","builder":"0x{builder}"}}"#)).body
    };
    assert_eq!([fee("fe"), fee("33"), fee("0a")], ["12", "0", "0"]);

    // Full names, contracts and fee shares of tokens are not stored.
    // Debug details are part of a token row, so without tokens the reply is the same.
    let debug = r#"{"type":"spotMeta","includeDebugDetails":true}"#;
    assert_eq!(ask("spotMeta").body, r#"{"universe":[],"tokens":[]}"#);
    assert_eq!(send(debug).body, r#"{"universe":[],"tokens":[]}"#);
    let usdc = SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 };
    engine.write().unwrap().register_spot_token(usdc);
    assert_eq!(ask("spotMeta").status_code, 500);
    assert_eq!(send(debug).status_code, 500);
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spot_balances_are_answered_in_the_json_of_node_115() {
    let dir = std::env::temp_dir().join(format!("hl-spot-state-{}", std::process::id()));
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let user = [7; 20];
    let ask = |engine: &NodeEngine| {
        spot_state::json(engine.spot_tokens(), engine.spot_user_balances(&user))
    };
    assert_eq!(ask(&engine).unwrap(), r#"{"balances":[]}"#);
    for (name, wei_decimals) in [("first", 8), ("PURR", 5), ("a\"b", 0), ("WIDE", 18)] {
        engine.register_spot_token(SpotTokenSpec { name: name.into(), sz_decimals: 0, wei_decimals });
    }
    // Credited out of order. Token 2 is credited with nothing.
    for (token, wei) in [(3, 1_234_567_891_500_000_000), (2, 0), (1, 100_000), (0, 1)] {
        engine.credit_spot_user_balance(user, token, wei).unwrap();
    }
    let row = |coin: &str, token: usize, total: &str| {
        format!(r#"{{"coin":"{coin}","token":{token},"total":"{total}","hold":"0.0","entryNtl":"0.0"}}"#)
    };
    // Token 0 is always called USDC. Ten decimals are kept.
    let rows = [row("USDC", 0, "0.00000001"), row("PURR", 1, "1.0"), row("WIDE", 3, "1.2345678915")];
    assert_eq!(ask(&engine).unwrap(), format!(r#"{{"balances":[{}]}}"#, rows.join(",")));
    engine.credit_spot_user_balance(user, 2, u64::MAX).unwrap();
    assert!(ask(&engine).unwrap().contains(&row(r#"a\"b"#, 2, "18446744073709551616.0")));
    // A balance of a token that does not exist has no name or unit.
    engine.credit_spot_user_balance(user, 4, 1).unwrap();
    assert_eq!(ask(&engine), Err("no token 4".into()));

    // `hold` is in units of the token and `entryNtl` always has eight decimals. A
    // row needs one of `total` and `hold`.
    let balances = [(0, 0, 9), (0, 250_000, 0), (300_000, 100_000, 1_250_000_000)];
    let balances = balances.map(|(total, hold, entry_ntl)| SpotBalance { total, hold, entry_ntl });
    let purr = engine.spot_tokens()[1].clone();
    let tokens = [purr.clone(), purr.clone(), purr];
    assert_eq!(
        spot_state::json(&tokens, balances.into_iter().enumerate()).unwrap(),
        concat!(
            r#"{"balances":[{"coin":"PURR","token":1,"total":"0.0","hold":"2.5","entryNtl":"0.0"},"#,
            r#"{"coin":"PURR","token":2,"total":"3.0","hold":"1.0","entryNtl":"12.5"}]}"#
        )
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn delegator_summary_uses_the_native_unit_and_the_requested_users_pending_rows() {
    use node115_staking::delegation::UserDelegation;
    use node115_staking::jailing::JailingTime;

    let dir = std::env::temp_dir().join(format!("hl-delegator-info-{}", std::process::id()));
    let mut state = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    for (name, wei_decimals) in [("USDC", 8), ("HYPE", 3)] {
        state.register_spot_token(SpotTokenSpec { name: name.into(), sz_decimals: 1, wei_decimals });
    }
    let user = [7; 20];
    let other = [8; 20];
    let now = JailingTime::EPOCH;
    state.credit_staking_balance(user, 4_321);
    state.credit_staking_balance(other, 100);
    for (owner, amount) in [(user, 400), (user, 31), (other, 100)] {
        state.queue_staking_withdrawal(now, owner, amount).unwrap();
    }
    let stake = |amount| UserDelegation { amount, locked_until: now };
    state.delegations_mut().user_delegations.insert(user, [([1; 20], stake(123)), ([2; 20], stake(500))].into());
    let only_stake = [9; 20];
    state.delegations_mut().user_delegations.insert(only_stake, [([2; 20], stake(27))].into());
    let overflow = [10; 20];
    state.delegations_mut().user_delegations.insert(overflow, [([1; 20], stake(u64::MAX)), ([2; 20], stake(1))].into());

    let engine = Arc::new(RwLock::new(state));
    let server = LocalHttpServer::start(
        Arc::clone(&engine),
        HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        },
    )
    .unwrap();
    for (owner, expected) in [
        (user, r#"{"delegated":"0.623","undelegated":"3.89","totalPendingWithdrawal":"0.431","nPendingWithdrawals":2}"#),
        (other, r#"{"delegated":"0.0","undelegated":"0.0","totalPendingWithdrawal":"0.1","nPendingWithdrawals":1}"#),
        (only_stake, r#"{"delegated":"0.027","undelegated":"0.0","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}"#),
        (overflow, r#"{"delegated":"0.0","undelegated":"0.0","totalPendingWithdrawal":"0.0","nPendingWithdrawals":0}"#),
    ] {
        let address = hl_node::engine::format_hex_20(&owner);
        let body = format!(r#"{{"type":"delegatorSummary","user":"{address}"}}"#);
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(reply.status_code, 200);
        assert_eq!(reply.body, expected);
    }
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// `vectors.tsv` holds the replies of the interpreted #115 code.
#[test]
fn delegations_are_answered_as_by_node_115() {
    use node115_staking::delegation::UserDelegation;
    use node115_staking::jailing::JailingTime;

    let vectors =
        include_str!("../../../research/work-items/RE-012-i3929-delegations-reply/vectors.tsv");
    let mut cases = 0;
    for line in vectors.lines().skip(1) {
        let [name, decimals, rows, expected] = line.split('\t').collect::<Vec<_>>()[..] else {
            panic!("{line}")
        };
        let dir = std::env::temp_dir().join(format!("hl-delegations-{cases}-{}", std::process::id()));
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
        if let Ok(wei_decimals) = decimals.parse() {
            engine.register_spot_token(SpotTokenSpec { name: "HYPE".into(), sz_decimals: 0, wei_decimals });
        }
        let number = |text: &str| text.parse::<u64>().unwrap();
        let stakes: std::collections::BTreeMap<_, _> = rows
            .split(';')
            .filter(|row| !row.is_empty())
            .map(|row| {
                let [validator, amount, day, second, nano] =
                    row.split(',').map(number).collect::<Vec<_>>()[..]
                else {
                    panic!("{row}")
                };
                let locked_until = JailingTime::new(day as i32, second as u32, nano as u32);
                ([validator as u8; 20], UserDelegation { amount, locked_until })
            })
            .collect();
        if !stakes.is_empty() {
            engine.delegations_mut().user_delegations.insert([7; 20], stakes);
        }
        let config = HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: false,
        };
        let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
        let body = format!(r#"{{"type":"delegations","user":"0x{}"}}"#, "07".repeat(20));
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!((reply.status_code, reply.body.as_str()), (200, expected), "{name}");
        server.stop();
        let _ = std::fs::remove_dir_all(&dir);
        cases += 1;
    }
    assert_eq!(cases, 7);
}
