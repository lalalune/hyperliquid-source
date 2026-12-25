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
fn malformed_access_list_entries_are_invalid_params() {
    // Target readers: the entry list is #115's Vec<AccessListItem>
    // (RE-002-access-list-json); `address` is the 20-byte fixed-bytes
    // value and each `storageKeys` entry a B256, both read through the
    // fixed-bytes reader 0x298e150 (byte-array form included). Unknown or
    // duplicate fields are rejected. Counting entries without parsing
    // them charged intrinsic gas for entries the target rejects, and
    // eth_call accepted any value.
    let to = format!("0x{}", "22".repeat(20));
    let addr = format!("0x{}", "11".repeat(20));
    let key = format!("0x{}", "00".repeat(31) + "01");
    for access_list in [
        "[123]".to_string(),
        r#"[{"storageKeys":[]}]"#.to_string(),
        format!(r#"[{{"address":"0x1234","storageKeys":[]}}]"#),
        format!(r#"[{{"address":"{addr}","storageKeys":["0xzz"]}}]"#),
        format!(r#"[{{"address":"{addr}","storageKeys":null}}]"#),
        format!(r#"[{{"address":"{addr}","extra":1}}]"#),
        format!(r#"[{{"address":"{addr}","address":"{addr}"}}]"#),
        r#""not-a-list""#.to_string(),
    ] {
        let params = format!(r#"{{"to":"{to}","accessList":{access_list}}}"#);
        for method in ["eth_estimateGas", "eth_call"] {
            let response = call(method, &params);
            assert!(
                response.contains(r#""code":-32602"#),
                "{method} {access_list}: {response}"
            );
        }
    }
    // A repeated accessList field is a duplicate field, not last-wins:
    // silently dropping the first list undercounts intrinsic gas.
    let params = format!(
        r#"{{"to":"{to}","accessList":[{{"address":"{addr}","storageKeys":["{key}"]}}],"accessList":[]}}"#
    );
    for method in ["eth_estimateGas", "eth_call"] {
        let response = call(method, &params);
        assert!(response.contains(r#""code":-32602"#), "{method}: {response}");
    }
}

#[test]
fn valid_access_list_still_counts_intrinsic_gas() {
    let to = format!("0x{}", "22".repeat(20));
    let addr = format!("0x{}", "11".repeat(20));
    let key = format!("0x{}", "00".repeat(31) + "01");
    // 21_000 + 2_400 (one address) + 1_900 (one slot) = 25_300 = 0x62d4.
    for access_list in [
        format!(r#"[{{"address":"{addr}","storageKeys":["{key}"]}}]"#),
        // storageKeys defaults to empty; array form is the serde struct
        // sequence form.
        format!(r#"[["{addr}",["{key}"]]]"#),
        // Fixed-bytes reader 0x298e150 forms: 20-byte array address and
        // 32-byte array storage key.
        format!(
            r#"[{{"address":[{}],"storageKeys":[[{}]]}}]"#,
            vec!["17"; 20].join(","),
            vec!["0"; 31].join(",") + ",1"
        ),
    ] {
        let params = format!(r#"{{"to":"{to}","accessList":{access_list}}}"#);
        let response = call("eth_estimateGas", &params);
        assert!(response.contains(r#""result":"0x62d4""#), "got {response}");
        let response = call("eth_call", &params);
        assert!(response.contains(r#""result":"0x""#), "got {response}");
    }
    // No storageKeys: 21_000 + 2_400 = 23_400 = 0x5b68. Null/absent
    // accessList is unchanged at 21_000 = 0x5208.
    let params = format!(r#"{{"to":"{to}","accessList":[{{"address":"{addr}"}}]}}"#);
    let response = call("eth_estimateGas", &params);
    assert!(response.contains(r#""result":"0x5b68""#), "got {response}");
    for params in [
        format!(r#"{{"to":"{to}","accessList":null}}"#),
        format!(r#"{{"to":"{to}"}}"#),
    ] {
        let response = call("eth_estimateGas", &params);
        assert!(response.contains(r#""result":"0x5208""#), "got {response}");
    }
}
