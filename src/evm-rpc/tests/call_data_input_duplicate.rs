//! A repeated `data`/`input` field in an `eth_call`/`eth_estimateGas`
//! request is invalid params, not last-wins: hl-node's typed
//! `RawCallRequest` deserialization rejects duplicate fields (#115
//! `0x1e28583`). Before the fix `get_field` returned the last entry, so
//! `{"data":"0xa9059cbb","data":"0x"}` estimated a plain 21_000 transfer
//! and a malformed first value shadowed by a valid second one was accepted.

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, params: &str) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[{params}]}}"#
    );
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

#[test]
fn repeated_data_or_input_is_invalid_params() {
    let to = format!("0x{}", "22".repeat(20));
    for params in [
        // Real calldata dropped by a trailing empty alias.
        format!(r#"{{"to":"{to}","data":"0xa9059cbb","data":"0x"}}"#),
        format!(r#"{{"to":"{to}","input":"0xa9059cbb","input":"0x"}}"#),
        // Malformed first value shadowed by a valid second one.
        format!(r#"{{"to":"{to}","data":"0xzz","data":"0x"}}"#),
        format!(r#"{{"to":"{to}","input":"0xzz","input":"0x1234"}}"#),
        // Even identical repeats are duplicate fields.
        format!(r#"{{"to":"{to}","data":"0x1234","data":"0x1234"}}"#),
    ] {
        for method in ["eth_estimateGas", "eth_call"] {
            let response = call(method, &params);
            assert!(response.contains(r#""code":-32602"#), "{method} {params}: {response}");
        }
    }
}

#[test]
fn single_alias_requests_are_unchanged() {
    let to = format!("0x{}", "22".repeat(20));
    // 2 nonzero bytes: tokens = 8, EIP-7623 floor 21_000 + 80 = 0x5258.
    for params in [
        format!(r#"{{"to":"{to}","data":"0x1234"}}"#),
        format!(r#"{{"to":"{to}","input":"0x1234"}}"#),
        format!(r#"{{"to":"{to}","data":"0x1234","input":"0x1234"}}"#),
        format!(r#"{{"to":"{to}","data":null,"input":"0x1234"}}"#),
    ] {
        let response = call("eth_estimateGas", &params);
        assert!(response.contains(r#""result":"0x5258""#), "{params}: {response}");
        let response = call("eth_call", &params);
        assert!(response.contains(r#""result":"0x""#), "{params}: {response}");
    }
}
