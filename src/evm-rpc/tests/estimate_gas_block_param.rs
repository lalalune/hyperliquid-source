//! `eth_estimateGas` takes the same optional block parameter as
//! `eth_call`: it selects the state the estimate runs against, so a
//! bogus tag, a non-string value, or an unknown block hash must be
//! invalid params instead of an estimate silently taken at latest.

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn estimate(block_param: Option<&str>) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let to = format!("0x{}", "22".repeat(20));
    let params = match block_param {
        Some(block) => format!(r#"[{{"to":"{to}"}},{block}]"#),
        None => format!(r#"[{{"to":"{to}"}}]"#),
    };
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_estimateGas","params":{params}}}"#
    );
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

#[test]
fn estimate_gas_rejects_an_unresolvable_block_parameter() {
    let unknown_hash = format!(r#""0x{}""#, "ab".repeat(32));
    for block in [r#""bogus""#, "123", unknown_hash.as_str()] {
        let response = estimate(Some(block));
        assert!(
            response.contains(r#""code":-32602"#),
            "block {block}: {response}"
        );
    }
}

#[test]
fn estimate_gas_still_answers_without_or_with_a_valid_block_parameter() {
    for block in [None, Some(r#""latest""#), Some(r#""earliest""#), Some(r#""0x0""#)] {
        let response = estimate(block);
        assert!(
            response.contains(r#""result":"0x5208""#),
            "block {block:?}: {response}"
        );
    }
}
