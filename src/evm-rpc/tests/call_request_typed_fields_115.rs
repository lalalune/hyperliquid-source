//! #115 `TransactionRequest::deserialize` (`0x1e26230..0x1e28e9d`) typed fields:
//! - `from`/`to`: `Address`/`TxKind` (`0x298d2f0`/`0x26e5b70` -> exact 20B hex or 20B array)
//! - `gas`: `ruint` u64 (`0x29a0530 -> 0x29ffb40`)
//! - `value`: `ruint` U256 (`0x22a8980 -> 0x29ff420`)
//! - `gasPrice`/`maxFeePerGas`/`maxPriorityFeePerGas`/`maxFeePerBlobGas`:
//!   `ruint` u128 (`0x29aeb00 -> 0x2a00130`)
//! - `blobVersionedHashes`: `Vec<B256>` (`0x22ad210 -> 0x1e398d0 -> 0x298e150`)
//! - Fee conflicts: `gasPrice` + dynamic fee (`0x941260`), `priority > maxFee` (`0x941518`).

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
fn malformed_typed_fields_and_fee_conflicts_are_invalid_params() {
    let to = format!("0x{}", "22".repeat(20));
    let over_padded_addr = format!("0x00{}", "22".repeat(20));
    let u128_overflow = format!("0x1{}", "0".repeat(32));
    for params in [
        // Bad from/to (short, over-padded, wrong type, wrong array len).
        r#"{"from":"0x1234"}"#.to_string(),
        format!(r#"{{"from":"{over_padded_addr}","to":"{to}"}}"#),
        r#"{"to":"0xzz"}"#.to_string(),
        format!(r#"{{"to":{:?}}}"#, [0x22u8; 19]),
        // Bad gas (non-hex, > u64, negative).
        format!(r#"{{"to":"{to}","gas":"0xzz"}}"#),
        format!(r#"{{"to":"{to}","gas":"0x10000000000000000"}}"#),
        format!(r#"{{"to":"{to}","gas":-1}}"#),
        // Bad value (non-hex, > U256).
        format!(r#"{{"to":"{to}","value":"0xzz"}}"#),
        format!(r#"{{"to":"{to}","value":"0x1{}"}}"#, "0".repeat(64)),
        // Fee fields are u128 in #115 (0x29aeb00 -> 0x2a00130): 2^128 overflows!
        format!(r#"{{"to":"{to}","gasPrice":"{u128_overflow}"}}"#),
        format!(r#"{{"to":"{to}","maxFeePerGas":"{u128_overflow}"}}"#),
        format!(r#"{{"to":"{to}","maxPriorityFeePerGas":"{u128_overflow}"}}"#),
        format!(r#"{{"to":"{to}","maxFeePerBlobGas":"{u128_overflow}"}}"#),
        // Bad blobVersionedHashes.
        format!(r#"{{"to":"{to}","blobVersionedHashes":"0x1234"}}"#),
        format!(r#"{{"to":"{to}","blobVersionedHashes":["0x1234"]}}"#),
        // Fee conflicts (#115 0x941260 and 0x941518).
        format!(r#"{{"to":"{to}","gasPrice":"0x1","maxFeePerGas":"0x2"}}"#),
        format!(r#"{{"to":"{to}","gasPrice":"0x1","maxPriorityFeePerGas":"0x1"}}"#),
        format!(r#"{{"to":"{to}","maxFeePerGas":"0x5","maxPriorityFeePerGas":"0x6"}}"#),
        format!(r#"{{"to":"{to}","maxFeePerGas":5,"maxPriorityFeePerGas":6}}"#),
    ] {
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
fn node115_valid_typed_fields_succeed() {
    let addr_hex = "22".repeat(20);
    let addr_arr = format!("{:?}", [0x22u8; 20]);
    let blob_arr = format!("{:?}", [0x01u8; 32]);
    let u128_max = format!("0x{}", "f".repeat(32));
    for params in [
        // Standard hex form + max u128 fee.
        format!(
            r#"{{"from":"0x{addr_hex}","to":"0x{addr_hex}","gas":"0x5208","value":"0x0","maxFeePerGas":"{u128_max}","maxPriorityFeePerGas":"0x1","maxFeePerBlobGas":"0x1"}}"#
        ),
        // JSON numbers, decimal strings, empty/"0x" strings, 20-byte arrays, 32-byte blob hash array.
        format!(
            r#"{{"from":{addr_arr},"to":{addr_arr},"gas":21000,"value":"0","gasPrice":"100","blobVersionedHashes":[{blob_arr}]}}"#
        ),
        format!(
            r#"{{"from":"{addr_hex}","to":"{addr_hex}","gas":"0x","value":"","maxFeePerGas":"0x00000000000000000000000000000000000a","maxPriorityFeePerGas":10}}"#
        ),
    ] {
        let est = call("eth_estimateGas", &params);
        assert!(est.contains(r#""result":"0x5208""#), "estimate {params}: {est}");
        let res = call("eth_call", &params);
        assert!(res.contains(r#""result":"0x""#), "call {params}: {res}");
    }
}
