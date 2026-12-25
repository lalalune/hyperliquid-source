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
fn replaced_account_entry_skips_apply_stage_refusals() {
    let to = format!("0x{}", "22".repeat(20));
    let account = format!("0x{}", "11".repeat(20));
    // hl-node reads overrides into a map keyed by the parsed account, so a
    // repeated account replaces the earlier entry (reader vectors
    // RE-012-i11361-state-overrides). The truncated EIP-7702 designator is
    // refused by hl-node's apply stage, which only sees the surviving entry.
    // The second spelling has no `0x` prefix but is the same account.
    let bare = "11".repeat(20);
    let params = format!(
        r#"{{"to":"{to}"}},"latest",{{"{account}":{{"code":"0xef01"}},"{bare}":{{"balance":"0x1","nonce":"0x2"}}}}"#
    );
    for method in ["eth_call", "eth_estimateGas"] {
        let response = call(method, &params);
        assert!(
            !response.contains("Eip7702"),
            "{method} {params}: {response}"
        );
        assert!(
            response.contains(r#""result":"#),
            "{method} {params}: {response}"
        );
    }
}

#[test]
fn surviving_and_reader_stage_errors_still_refuse() {
    let to = format!("0x{}", "22".repeat(20));
    let account = format!("0x{}", "11".repeat(20));
    // The surviving (last) entry carries the truncated designator: refused.
    let params = format!(
        r#"{{"to":"{to}"}},"latest",{{"{account}":{{"balance":"0x1"}},"{account}":{{"code":"0xef01"}}}}"#
    );
    let response = call("eth_call", &params);
    assert!(response.contains(r#""code":-32602"#), "got {response}");
    assert!(
        response.contains("Invalid bytecode: Eip7702 is not 23 bytes long"),
        "got {response}"
    );

    // A replaced entry is still read: a malformed balance quantity in it is
    // a reader-stage error even though a later entry replaces the account.
    let params = format!(
        r#"{{"to":"{to}"}},"latest",{{"{account}":{{"balance":"0xzz"}},"{account}":{{"nonce":"0x1"}}}}"#
    );
    let response = call("eth_call", &params);
    assert!(response.contains(r#""code":-32602"#), "got {response}");
    assert!(response.contains("Invalid params"), "got {response}");
}
