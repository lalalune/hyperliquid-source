//! #115 `TransactionRequest::deserialize` (`0x1e26230..0x1e28e9d`) reads:
//! - `nonce` and `chainId` through `0x29a0530 -> 0x29ffb40` (`ruint` u64 quantity),
//! - `type` through `0x29aec70 -> 0x29fee40` + `cmp rax, 0x100` (`ruint` u8 quantity).
//! All three accept JSON numbers, decimal/`0x` strings, empty/`"0x"` as zero,
//! and over-padded hex, and reject overflow, negative/non-numeric tokens, and
//! duplicate occurrences (including `null` duplicates).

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
fn malformed_or_repeated_nonce_chain_id_or_type_is_invalid_params() {
    let to = format!("0x{}", "22".repeat(20));
    for params in [
        format!(r#"{{"to":"{to}","nonce":"0xzz"}}"#),
        format!(r#"{{"to":"{to}","nonce":"0x10000000000000000"}}"#),
        format!(r#"{{"to":"{to}","nonce":-1}}"#),
        format!(r#"{{"to":"{to}","nonce":true}}"#),
        format!(r#"{{"to":"{to}","nonce":[]}}"#),
        format!(r#"{{"to":"{to}","nonce":"0x1","nonce":"0x2"}}"#),
        format!(r#"{{"to":"{to}","nonce":null,"nonce":null}}"#),
        format!(r#"{{"to":"{to}","chainId":"0xzz"}}"#),
        format!(r#"{{"to":"{to}","chainId":"0x10000000000000000"}}"#),
        format!(r#"{{"to":"{to}","chainId":false}}"#),
        format!(r#"{{"to":"{to}","chainId":"0x1","chainId":null}}"#),
        format!(r#"{{"to":"{to}","type":"0xzz"}}"#),
        format!(r#"{{"to":"{to}","type":"0x100"}}"#),
        format!(r#"{{"to":"{to}","type":256}}"#),
        format!(r#"{{"to":"{to}","type":-1}}"#),
        format!(r#"{{"to":"{to}","type":true}}"#),
        format!(r#"{{"to":"{to}","type":"0x2","type":"0x2"}}"#),
    ] {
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
fn node115_valid_nonce_chain_id_and_type_forms_succeed() {
    let to = format!("0x{}", "22".repeat(20));
    for params in [
        format!(r#"{{"to":"{to}","nonce":"0x0","chainId":"0x3e7","type":"0x2"}}"#),
        format!(r#"{{"to":"{to}","nonce":7,"chainId":999,"type":2}}"#),
        format!(r#"{{"to":"{to}","nonce":"7","chainId":"999","type":"2"}}"#),
        format!(r#"{{"to":"{to}","nonce":"0x","chainId":"","type":"0x"}}"#),
        format!(
            r#"{{"to":"{to}","nonce":"0x00000000000000000001","chainId":"0x000000000000000003e7","type":"0x00ff"}}"#
        ),
        format!(r#"{{"to":"{to}","nonce":null,"chainId":null,"type":null}}"#),
    ] {
        let est = call("eth_estimateGas", &params);
        assert!(est.contains(r#""result":"0x5208""#), "estimate {params}: {est}");
        let res = call("eth_call", &params);
        assert!(res.contains(r#""result":"0x""#), "call {params}: {res}");
    }
}
