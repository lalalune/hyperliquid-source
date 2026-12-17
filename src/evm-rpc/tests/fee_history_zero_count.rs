//! #115 fee-history poll 0x2a1fe6b and success encoder 0x22e0850.
use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn history(params: &str) -> String {
    let backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
    let request =
        format!(r#"{{"jsonrpc":"2.0","id":7,"method":"eth_feeHistory","params":{params}}}"#);
    server.handle_http_body(request.as_bytes()).1
}

const EMPTY: &str = r#"{"jsonrpc":"2.0","id":7,"result":{"gasUsedRatio":[],"oldestBlock":"0x0"}}"#;

#[test]
fn zero_omits_rewards_even_when_requested() {
    for params in [
        r#"[0,"latest"]"#,
        r#"[0,"latest",[]]"#,
        r#"["0x0","latest",[50]]"#,
    ] {
        assert_eq!(history(params), EMPTY, "{params}");
    }
}

#[test]
fn zero_skips_semantic_checks_that_reject_one_block() {
    let too_many = format!(r#""latest",{:?}"#, [0; 101]);
    for args in [
        r#""latest",[50,100,99]"#,
        r#""latest",[101,102]"#,
        &too_many,
        r#""0xffffffffffffffff""#,
    ] {
        let error = history(&format!("[1,{args}]"));
        assert!(error.contains(r#""code":-32602"#), "{error}");
        assert_eq!(history(&format!("[0,{args}]")), EMPTY, "{args}");
    }
}

#[test]
fn zero_still_requires_typed_parameters() {
    for params in [
        r#"[0,"latest",[50,false]]"#,
        r#"[0,"latest",false]"#,
        r#"[0,"bogus",[]]"#,
    ] {
        let error = history(params);
        assert!(error.contains(r#""code":-32602"#), "{params} -> {error}");
    }
}
