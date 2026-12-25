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
fn malformed_nonce_chain_id_or_type_is_invalid_params() {
    // #115 reads `nonce`/`chainId` as 64-bit optional quantities (bad
    // hex and >64-bit values are errors) and `type` is capped at
    // `0xff`. These handlers never read the three fields, so every
    // case below used to succeed (`0x` / `0x5208`).
    let addr = format!("0x{}", "22".repeat(20));
    for field in [
        r#""nonce":"0xzz""#.to_string(),
        format!(r#""nonce":"0x{}""#, "f".repeat(17)),
        r#""chainId":"0xzz""#.to_string(),
        r#""type":"0x100""#.to_string(),
        r#""type":2"#.to_string(),
        r#""nonce":"0x1","nonce":"0x2""#.to_string(),
        r#""nonce":"0x1","nonce":null"#.to_string(),
        r#""chainId":"0x3e7","chainId":"0x3e7""#.to_string(),
        r#""type":"0x2","type":null"#.to_string(),
    ] {
        let params = format!(r#"{{"to":"{addr}",{field}}}"#);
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
fn well_formed_nonce_chain_id_and_type_are_unchanged() {
    let addr = format!("0x{}", "22".repeat(20));
    for field in [
        r#""nonce":"0x1","chainId":"0x3e7","type":"0x2""#.to_string(),
        r#""nonce":null,"chainId":null,"type":null"#.to_string(),
        format!(r#""nonce":"0x{}""#, "f".repeat(16)),
        r#""type":"0xff""#.to_string(),
        r#""type":"0x0""#.to_string(),
        r#""nonce":123,"chainId":123"#.to_string(),
        r#""nonce":"0x","chainId":"""#.to_string(),
        r#""nonce":"1","chainId":"999""#.to_string(),
        format!(r#""nonce":"0x{}1""#, "0".repeat(18)),
    ] {
        let params = format!(r#"{{"to":"{addr}",{field}}}"#);
        let response = call("eth_estimateGas", &params);
        assert!(
            response.contains(r#""result":"0x5208""#),
            "{params}: {response}"
        );
        let response = call("eth_call", &params);
        assert!(
            response.contains(r#""result":"0x""#),
            "{params}: {response}"
        );
    }
}
