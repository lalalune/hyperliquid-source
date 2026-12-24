//! A call object's `chainId` names the only chain it is valid on: on
//! Mainnet (999 = 0x3e7) a request carrying another chain's id must be
//! invalid params in both `eth_call` and `eth_estimateGas`, not executed.
use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, params: &str) -> String {
    let backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
    let request =
        format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{params}}}"#);
    server.handle_http_body(request.as_bytes()).1
}

const TO: &str = r#""to":"0x0000000000000000000000000000000000000001""#;

#[test]
fn foreign_chain_id_is_invalid_params() {
    for method in ["eth_call", "eth_estimateGas"] {
        for chain_id in [r#""0x1""#, "1", r#""0x3e6""#] {
            let reply = call(method, &format!(r#"[{{{TO},"chainId":{chain_id}}}]"#));
            assert!(reply.contains(r#""code":-32602"#), "{method} {chain_id} -> {reply}");
        }
    }
}

#[test]
fn own_absent_or_null_chain_id_still_executes() {
    for chain_id in [r#","chainId":"0x3e7""#, r#","chainId":999"#, r#","chainId":null"#, ""] {
        let reply = call("eth_call", &format!(r#"[{{{TO}{chain_id}}}]"#));
        assert!(reply.contains(r#""result":"0x""#), "{chain_id} -> {reply}");
        let reply = call("eth_estimateGas", &format!(r#"[{{{TO}{chain_id}}}]"#));
        assert!(reply.contains(r#""result":"0x5208""#), "{chain_id} -> {reply}");
    }
}
