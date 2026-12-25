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
fn malformed_overrides_and_extra_params_are_invalid() {
    let to = format!("0x{}", "22".repeat(20));
    let account = format!("0x{}", "11".repeat(20));
    let slot = format!("0x{}", "00".repeat(32));
    let cases = [
        // eth_call: state and stateDiff together.
        ("eth_call", format!(r#"{{"to":"{to}"}},"latest",{{"{account}":{{"state":{{"{slot}":"{slot}"}},"stateDiff":{{"{slot}":"{slot}"}}}}}}"#)),
        // eth_call: non-address state-override key.
        ("eth_call", format!(r#"{{"to":"{to}"}},"latest",{{"0x1234":{{"balance":"0x1"}}}}"#)),
        // eth_call: unknown account field.
        ("eth_call", format!(r#"{{"to":"{to}"}},"latest",{{"{account}":{{"bogus":1}}}}"#)),
        // eth_call: short coinbase in block overrides.
        ("eth_call", format!(r#"{{"to":"{to}"}},"latest",null,{{"coinbase":"0x1234"}}"#)),
        // eth_call: repeated number/blockNumber alias.
        ("eth_call", format!(r#"{{"to":"{to}"}},"latest",null,{{"number":"0x1","blockNumber":"0x1"}}"#)),
        // eth_call: fifth positional argument.
        ("eth_call", format!(r#"{{"to":"{to}"}},"latest",null,null,{{}}"#)),
        // eth_estimateGas: malformed state override.
        ("eth_estimateGas", format!(r#"{{"to":"{to}"}},"latest",{{"{account}":{{"state":{{}},"stateDiff":{{}}}}}}"#)),
        // eth_estimateGas: fourth positional argument is not in the #115 visitor.
        ("eth_estimateGas", format!(r#"{{"to":"{to}"}},"latest",null,{{}}"#)),
    ];
    for (method, params) in cases {
        let response = call(method, &params);
        assert!(response.contains(r#""code":-32602"#), "{method} {params}: {response}");
    }
}

#[test]
fn well_formed_overrides_still_work() {
    let to = format!("0x{}", "22".repeat(20));
    let account = format!("0x{}", "11".repeat(20));
    let slot = format!("0x{}", "00".repeat(32));
    let params = format!(
        r#"{{"to":"{to}"}},"latest",{{"{account}":{{"balance":"0x1","nonce":"0x2","stateDiff":{{"{slot}":"{slot}"}}}}}},{{"number":"0x1","coinbase":"{account}","gasLimit":"0x100"}}"#
    );
    let response = call("eth_call", &params);
    assert!(response.contains(r#""result":"0x""#), "got {response}");

    let params = format!(
        r#"{{"to":"{to}"}},"latest",{{"{account}":{{"balance":1}}}}"#
    );
    let response = call("eth_estimateGas", &params);
    assert!(response.contains(r#""result":"0x5208""#), "got {response}");
}
