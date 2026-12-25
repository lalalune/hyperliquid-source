//! The #115 BlockId reader `0x26e32c0` reads the object form's `blockHash`
//! through `0x298e150` (`0x26e3776`), the single-hash reader that accepts a
//! 32-byte array as well as the hex string. `eth_getBlockReceipts` already
//! accepts the array form; the account reads and `eth_call`/`eth_estimateGas`,
//! which only decode the block argument, must accept it too (issue #19174).

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, params: &str) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

fn requests(block: &str) -> Vec<(&'static str, String)> {
    let a = format!(r#""0x{}""#, "11".repeat(20));
    vec![
        ("eth_getBalance", format!("[{a},{block}]")),
        ("eth_getCode", format!("[{a},{block}]")),
        ("eth_getTransactionCount", format!("[{a},{block}]")),
        ("eth_getStorageAt", format!(r#"[{a},"0x0",{block}]"#)),
        (
            "eth_getStorageAt",
            format!(r#"{{"address":{a},"index":"0x0","blockId":{block}}}"#),
        ),
        ("eth_call", format!(r#"[{{"to":{a}}},{block}]"#)),
        ("eth_estimateGas", format!(r#"[{{"to":{a}}},{block}]"#)),
    ]
}

#[test]
fn array_block_hash_is_accepted_like_the_hex_string() {
    let bytes = vec!["171"; 32].join(",");
    for block in [
        format!(r#"{{"blockHash":[{bytes}]}}"#),
        format!(r#"{{"blockHash":[{bytes}],"requireCanonical":true}}"#),
        format!(r#"{{"requireCanonical":false,"blockHash":[{bytes}]}}"#),
    ] {
        for (method, params) in requests(&block) {
            let response = call(method, &params);
            assert!(
                response.contains(r#""result":"#),
                "{method} {params}: {response}"
            );
        }
    }
    // Control: the sibling that resolves the BlockId already accepts it
    // (unknown hash replies null, not invalid params).
    let response = call("eth_getBlockReceipts", &format!(r#"[{{"blockHash":[{bytes}]}}]"#));
    assert!(response.contains(r#""result":null"#), "{response}");
}

#[test]
fn malformed_array_block_hash_is_invalid_params() {
    let short = vec!["171"; 31].join(",");
    let mut over = vec!["171"; 31];
    over.push("256");
    let over = over.join(",");
    for block in [
        format!(r#"{{"blockHash":[{short}]}}"#),
        format!(r#"{{"blockHash":[{over}]}}"#),
        r#"{"blockHash":[]}"#.to_string(),
    ] {
        for (method, params) in requests(&block) {
            let response = call(method, &params);
            assert!(
                response.contains(r#""code":-32602"#),
                "{method} {params}: {response}"
            );
        }
    }
}

/// The reader at 0x2694568 probes for an extra byte. An out-of-range
/// integer advances the cursor but yields no byte. A nested value leaves
/// its opening delimiter in front of the closing check at 0x298e2b1.
#[test]
fn object_hash_probe_must_reach_the_array_end() {
    let bytes = ["171"; 32].join(",");
    let hash = format!("[{bytes}]");
    let scalar = format!("[{bytes},256]");
    for (block, accepted) in [
        (format!(r#"{{"blockHash":{scalar}}}"#), true),
        (format!(r#"{{"blockHash":[{bytes},255]}}"#), false),
        (format!(r#"{{"blockHash":[{bytes},[]]}}"#), false),
        (format!(r#"{{"blockHash":[{bytes},{{}}]}}"#), false),
        (format!(r#"{{"blockHash":[{bytes},256,0]}}"#), false),
        (format!(r#"{{"blockHash":{hash},"blockNumber":"0x0"}}"#), false),
        (format!(r#"{{"blockHash":{hash},"blockHash":{hash}}}"#), false),
        (format!(r#"{{"blockHash":{hash},"requireCanonical":1}}"#), false),
    ] {
        for (method, params) in requests(&block) {
            let reply = call(method, &params);
            let expected = if accepted { r#""result":"# } else { r#""code":-32602"# };
            assert!(reply.contains(expected), "{method} {params}: {reply}");
        }
    }
}
