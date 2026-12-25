//! The account/storage/usingBigBlocks address is read by the same #115
//! `Address::deserialize` (`0x298d2f0`) as the call-request `from`/`to`
//! and the `eth_getLogs` address set entries: a 20-byte JSON array is
//! accepted as well as the hex string (`research/work-items/
//! RE-011-balance-read-115` address value arm `[` -> array visitor;
//! `RE-011-i3922-using-big-blocks` `0x1f2ac96`/`0x1f2ae55` ->
//! `0x298d2f0`). `parse_address_param` only took the string, so the
//! array form was `-32602` on these five methods alone.

use evm::EvmAccountRecord;
use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn seeded_server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.state.set_account(
        [0x11; 20],
        EvmAccountRecord {
            nonce: 7,
            balance: 0x1234_5678,
            code_hash: [0u8; 32],
        },
    );
    backend
        .state
        .set_contract([0x22; 20], [0xaa; 32], vec![0x60, 0x2a, 0x60, 0x00, 0xf3]);
    let mut slot = [0u8; 32];
    slot[31] = 0x05;
    let mut slot_val = [0u8; 32];
    slot_val[31] = 0x99;
    backend.state.sstore([0x22; 20], slot, slot_val);
    backend.big_block_users.insert([0x11; 20]);
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(8, 8, 5.0, 5.0))
}

fn call(srv: &mut EvmRpcServer, req: String) -> String {
    let (code, body) = srv.handle_http_body(req.as_bytes());
    assert_eq!(code, 200);
    body
}

#[test]
fn byte_array_address_matches_hex_string_on_account_reads() {
    let mut srv = seeded_server();
    let user_arr = vec!["17"; 20].join(",");
    let contract_arr = vec!["34"; 20].join(",");
    let cases = [
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":[[{user_arr}],"latest"]}}"#
            ),
            r#""result":"0x12345678""#.to_string(),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionCount","params":[[{user_arr}],"latest"]}}"#
            ),
            r#""result":"0x7""#.to_string(),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"eth_getCode","params":[[{contract_arr}],"latest"]}}"#
            ),
            r#""result":"0x602a6000f3""#.to_string(),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getStorageAt","params":[[{contract_arr}],"0x5","latest"]}}"#
            ),
            format!(r#""result":"0x{}99""#, "00".repeat(31)),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"eth_usingBigBlocks","params":[[{user_arr}]]}}"#
            ),
            r#""result":true"#.to_string(),
        ),
        // Named form resolves through the same reader.
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"eth_getBalance","params":{{"address":[{user_arr}]}}}}"#
            ),
            r#""result":"0x12345678""#.to_string(),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"eth_usingBigBlocks","params":{{"address":[{user_arr}]}}}}"#
            ),
            r#""result":true"#.to_string(),
        ),
        // A well-formed but unknown array address reads as empty/false.
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":8,"method":"eth_usingBigBlocks","params":[[{}]]}}"#,
                vec!["51"; 20].join(",")
            ),
            r#""result":false"#.to_string(),
        ),
    ];
    for (req, expected) in cases {
        let body = call(&mut srv, req.clone());
        assert!(body.contains(&expected), "req={req} got={body}");
    }
}

#[test]
fn malformed_array_address_is_still_invalid_params() {
    let mut srv = seeded_server();
    let short = vec!["17"; 19].join(",");
    let mut bad = vec!["17"; 19];
    bad.push("256");
    for req in [
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":[[{short}],"latest"]}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getBalance","params":[[{}],"latest"]}}"#,
            bad.join(",")
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"eth_usingBigBlocks","params":[[{short}]]}}"#
        ),
    ] {
        let body = call(&mut srv, req.clone());
        assert!(body.contains(r#""code":-32602"#), "req={req} got={body}");
    }
    // Hex-string form is unchanged.
    let body = call(
        &mut srv,
        format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getBalance","params":["0x{}","latest"]}}"#,
            "11".repeat(20)
        ),
    );
    assert!(body.contains(r#""result":"0x12345678""#), "got {body}");
}
