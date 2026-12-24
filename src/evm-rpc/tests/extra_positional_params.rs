//! Surplus positional params are invalid params, matching the hl-node
//! typed visitors (`http_server/evm_rpc_views.rs`), which reject
//! "too many parameters" for every read method. `dispatch_method` used
//! to read only the needed prefix and silently ignore the rest.

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    )
}

fn call(srv: &mut EvmRpcServer, id: u32, method: &str, params: &str) -> String {
    let req = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#);
    let (status, body) = srv.handle_http_body(req.as_bytes());
    assert_eq!(status, 200, "{method} {params}");
    body
}

#[test]
fn extra_positional_params_are_invalid_params() {
    let mut srv = server();
    let addr = format!("0x{}", "11".repeat(20));
    let hash = format!("0x{}", "00".repeat(32));
    // One surplus argument past each read method's hl-node arity.
    let cases: Vec<(&str, String)> = vec![
        ("eth_usingBigBlocks", format!(r#"["{addr}","extra"]"#)),
        ("eth_getBlockTransactionCountByNumber", r#"["latest",0]"#.into()),
        ("eth_getBlockTransactionCountByHash", format!(r#"["{hash}",0]"#)),
        ("eth_getTransactionByHash", format!(r#"["{hash}",0]"#)),
        ("eth_getTransactionReceipt", format!(r#"["{hash}",0]"#)),
        ("eth_getBlockReceipts", r#"["latest",0]"#.into()),
        ("eth_getSystemTxsByBlockNumber", r#"["latest",0]"#.into()),
        ("eth_getSystemTxsByBlockHash", format!(r#"["{hash}",0]"#)),
        ("eth_getBalance", format!(r#"["{addr}","latest",{{"junk":1}}]"#)),
        ("eth_getTransactionCount", format!(r#"["{addr}","latest",0]"#)),
        ("eth_getCode", format!(r#"["{addr}","latest",0]"#)),
        ("eth_getBlockByNumber", r#"["latest",false,0]"#.into()),
        ("eth_getBlockByHash", format!(r#"["{hash}",false,0]"#)),
        (
            "eth_getTransactionByBlockNumberAndIndex",
            r#"["latest","0x0",0]"#.into(),
        ),
        (
            "eth_getTransactionByBlockHashAndIndex",
            format!(r#"["{hash}","0x0",0]"#),
        ),
        (
            "eth_getStorageAt",
            format!(r#"["{addr}","0x0","latest",42]"#),
        ),
    ];
    for (id, (method, params)) in cases.iter().enumerate() {
        let body = call(&mut srv, id as u32 + 1, method, params);
        assert!(
            body.contains(r#""code":-32602"#),
            "{method} with surplus params must be invalid params: {body}"
        );
    }
}

#[test]
fn in_arity_and_named_params_are_unchanged() {
    let mut srv = server();
    let addr = format!("0x{}", "11".repeat(20));
    let hash = format!("0x{}", "00".repeat(32));
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "eth_usingBigBlocks",
            format!(r#"["{addr}"]"#),
            r#""result":false"#,
        ),
        (
            "eth_getBalance",
            format!(r#"["{addr}","latest"]"#),
            r#""result":"0x0""#,
        ),
        (
            "eth_getTransactionCount",
            format!(r#"["{addr}"]"#),
            r#""result":"0x0""#,
        ),
        (
            "eth_getCode",
            format!(r#"["{addr}","latest"]"#),
            r#""result":"0x""#,
        ),
        (
            "eth_getStorageAt",
            format!(r#"["{addr}","0x0","latest"]"#),
            r#""result":"0x0000000000000000000000000000000000000000000000000000000000000000""#,
        ),
        (
            "eth_getTransactionByHash",
            format!(r#"["{hash}"]"#),
            r#""result":null"#,
        ),
        // Named-object params resolve within arity and stay accepted.
        (
            "eth_getBalance",
            format!(r#"{{"address":"{addr}","blockId":"latest"}}"#),
            r#""result":"0x0""#,
        ),
        (
            "eth_usingBigBlocks",
            format!(r#"{{"address":"{addr}"}}"#),
            r#""result":false"#,
        ),
    ];
    for (id, (method, params, want)) in cases.iter().enumerate() {
        let body = call(&mut srv, id as u32 + 1, method, params);
        assert!(body.contains(want), "{method} {params}: {body}");
    }
}
