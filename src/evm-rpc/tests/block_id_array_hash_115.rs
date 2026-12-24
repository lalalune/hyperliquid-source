//! The block parameter of the state reads is decoded by the same #115
//! BlockId reader (`0x26e32c0`) as `eth_getBlockReceipts`, whose hash is
//! read through `0x298e150`: the 32-byte array form of `blockHash` must be
//! accepted there too, not only the hex string.

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, params: &str) -> String {
    let backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#
    );
    srv.handle_http_body(body.as_bytes()).1
}

#[test]
fn block_id_array_block_hash_matches_hex_string() {
    let addr = "0x0000000000000000000000000000000000000000";
    let zero_hash = format!("0x{}", "00".repeat(32));
    for method in ["eth_getBalance", "eth_getTransactionCount", "eth_getCode"] {
        let expected = call(method, &format!(r#"["{addr}",{{"blockHash":"{zero_hash}"}}]"#));
        assert!(expected.contains(r#""result":"#), "{method}: {expected}");
        assert_eq!(
            call(method, &format!(r#"["{addr}",{{"blockHash":{:?}}}]"#, [0u8; 32])),
            expected,
            "{method}"
        );
        // requireCanonical alongside the array hash is still admitted.
        assert_eq!(
            call(
                method,
                &format!(
                    r#"["{addr}",{{"blockHash":{:?},"requireCanonical":true}}]"#,
                    [0u8; 32]
                )
            ),
            expected,
            "{method}"
        );
        // A short array is still invalid params.
        assert!(
            call(method, &format!(r#"["{addr}",{{"blockHash":{:?}}}]"#, [0u8; 31]))
                .contains(r#""code":-32602"#),
            "{method}"
        );
    }
}
