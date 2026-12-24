use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(8, 8, 5.0, 5.0),
    )
}

const ADDR: &str = "0x2222222222222222222222222222222222222222";
const NO_MORE: &str = r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"Invalid params","data":"No more params"}}"#;
const BARE: &str =
    r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"Invalid params"}}"#;

#[test]
fn account_reads_missing_positional_params_carry_no_more_params_data() {
    let mut srv = server();
    // hl-node's typed visitors report an exhausted positional list as
    // MissingParams (-32602 with data "No more params"), like
    // eth_sendRawTransaction already does in this crate.
    for method in [
        "eth_usingBigBlocks",
        "eth_getBalance",
        "eth_getTransactionCount",
        "eth_getCode",
        "eth_getStorageAt",
    ] {
        for params in ["", r#","params":null"#, r#","params":[]"#] {
            let req = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}"{params}}}"#);
            assert_eq!(srv.handle_http_body(req.as_bytes()).1, NO_MORE, "{req}");
        }
    }
    // eth_getStorageAt with only the address: the slot is missing. The slot
    // is read before the address text is validated, so even a malformed
    // address string reports the missing slot first.
    for addr in [ADDR, "0xzz"] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"eth_getStorageAt","params":["{addr}"]}}"#
        );
        assert_eq!(srv.handle_http_body(req.as_bytes()).1, NO_MORE, "{req}");
    }
}

#[test]
fn account_reads_malformed_params_stay_bare_invalid_params() {
    let mut srv = server();
    for req in [
        // Present but malformed address values.
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_getBalance","params":[null]}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_getBalance","params":[123]}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_getBalance","params":["0xzz"]}"#.to_string(),
        // Non-string address fails deserialization before the missing slot.
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_getStorageAt","params":[123]}"#.to_string(),
        // Present but malformed slot.
        format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"eth_getStorageAt","params":["{ADDR}",null]}}"#
        ),
        // Named object missing its required field is a deserialize error,
        // not MissingParams.
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_getBalance","params":{}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_getStorageAt","params":{"address":"0x2222222222222222222222222222222222222222"}}"#
            .to_string(),
    ] {
        assert_eq!(srv.handle_http_body(req.as_bytes()).1, BARE, "{req}");
    }
}

#[test]
fn account_reads_with_required_params_still_answer() {
    let mut srv = server();
    for (req, want) in [
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"eth_usingBigBlocks","params":["{ADDR}"]}}"#
            ),
            r#""result":false"#,
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getBalance","params":["{ADDR}"]}}"#
            ),
            r#""result":"0x0""#,
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"eth_getStorageAt","params":["{ADDR}","0x0"]}}"#
            ),
            r#""result":"0x0000000000000000000000000000000000000000000000000000000000000000""#,
        ),
    ] {
        let (_, body) = srv.handle_http_body(req.as_bytes());
        assert!(body.contains(want), "{req} got {body}");
    }
}
