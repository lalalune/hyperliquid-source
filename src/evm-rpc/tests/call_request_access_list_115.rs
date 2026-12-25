//! #115 `AccessList::deserialize` (`0x1e2b8f0 -> 0x2684490 -> 0x1f99770`,
//! `alloy_eips::eip2930::AccessListItem`):
//! - Object form requires both `address` and `storageKeys` (`0x1f99bdd`/`0x1f99c08`),
//!   rejects duplicate fields, and ignores unknown fields (`0x1f9999a -> 0x1d75560`).
//! - Array form requires 2 elements `[address, storageKeys]` (`0x5d29ea`).
//! - `address` uses `0x298d2f0` (exact 20B hex optional `0x`, or 20B array).
//! - `storageKeys` uses `0x1e398d0 -> 0x298e150` (exact 32B hex optional `0x`, or 32B array).

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, params: &str) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[{params}]}}"#);
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

#[test]
fn malformed_access_list_is_invalid_params_on_both_call_and_estimate() {
    let to = format!("0x{}", "22".repeat(20));
    let addr = format!("0x{}", "11".repeat(20));
    let over_padded_addr = format!("0x00{}", "11".repeat(20));
    let key = format!("0x{}", "aa".repeat(32));
    for access_list in [
        r#""bogus""#.to_string(),
        "123".to_string(),
        "{}".to_string(),
        "[123]".to_string(),
        "[null]".to_string(),
        // Missing storageKeys (required in #115 0x1f99bdd -> 0x1f99c08).
        format!(r#"[{{"address":"{addr}"}}]"#),
        // Missing address.
        format!(r#"[{{"storageKeys":["{key}"]}}]"#),
        // Duplicate field.
        format!(r#"[{{"address":"{addr}","address":"{addr}","storageKeys":[]}}]"#),
        format!(r#"[{{"address":"{addr}","storageKeys":[],"storageKeys":[]}}]"#),
        // Over-padded address rejected by const_hex 0x167a9c0 (exact 20 bytes).
        format!(r#"[{{"address":"{over_padded_addr}","storageKeys":[]}}]"#),
        // Short address / short storage key.
        r#"[{"address":"0x1234","storageKeys":[]}]"#.to_string(),
        format!(r#"[{{"address":"{addr}","storageKeys":["0x1234"]}}]"#),
        // Non-array storageKeys.
        format!(r#"[{{"address":"{addr}","storageKeys":null}}]"#),
        // Array form requires 2 elements [address, storageKeys].
        format!(r#"[["{addr}"]]"#),
        format!(r#"[["{addr}",[],null]]"#),
    ] {
        let params = format!(r#"{{"to":"{to}","accessList":{access_list}}}"#);
        for method in ["eth_estimateGas", "eth_call"] {
            let response = call(method, &params);
            assert!(
                response.contains(r#""code":-32602"#),
                "{method} {params}: {response}"
            );
        }
    }
}

#[test]
fn valid_node115_access_list_forms_succeed_and_charge_intrinsic_gas() {
    let to = format!("0x{}", "22".repeat(20));
    let addr_hex = "11".repeat(20);
    let key_hex = "aa".repeat(32);
    let addr_arr = format!("{:?}", [0x11u8; 20]);
    let key_arr = format!("{:?}", [0xaau8; 32]);

    // 1 address + 2 storage keys: 21_000 + 2_400 + 2*1_900 = 27_200 = 0x6a40.
    for access_list in [
        format!(r#"[{{"address":"0x{addr_hex}","storageKeys":["0x{key_hex}","{key_hex}"],"extra":1}}]"#),
        format!(r#"[{{"address":"{addr_hex}","storageKeys":[{key_arr},"0x{key_hex}"]}}]"#),
        format!(r#"[{{"address":{addr_arr},"storageKeys":[{key_arr},{key_arr}]}}]"#),
        format!(r#"[[{addr_arr},[{key_arr},"0x{key_hex}"]]]"#),
    ] {
        let params = format!(r#"{{"to":"{to}","accessList":{access_list}}}"#);
        let est = call("eth_estimateGas", &params);
        assert!(est.contains(r#""result":"0x6a40""#), "estimate {params}: {est}");
        let res = call("eth_call", &params);
        assert!(res.contains(r#""result":"0x""#), "call {params}: {res}");
    }
}
