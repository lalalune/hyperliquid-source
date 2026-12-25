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
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

#[test]
fn positional_null_block_is_latest_for_account_state_reads() {
    let mut srv = seeded_server();
    let user = format!("0x{}", "11".repeat(20));
    let contract = format!("0x{}", "22".repeat(20));
    let cases = [
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["{user}",null]}}"#
            ),
            r#""result":"0x12345678""#.to_string(),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionCount","params":["{user}",null]}}"#
            ),
            r#""result":"0x7""#.to_string(),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"eth_getCode","params":["{contract}",null]}}"#
            ),
            r#""result":"0x602a6000f3""#.to_string(),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getStorageAt","params":["{contract}","0x5",null]}}"#
            ),
            format!(r#""result":"0x{}99""#, "00".repeat(31)),
        ),
        (
            format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"eth_call","params":[{{"to":"{contract}"}},null]}}"#
            ),
            r#""result":"0x""#.to_string(),
        ),
    ];
    for (req, expected) in cases {
        let (code, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(code, 200);
        assert!(body.contains(&expected), "req={req} got={body}");
    }
    // A malformed non-null block selector is still invalid params.
    let (_, body) = srv.handle_http_body(
        format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"eth_getBalance","params":["{user}","bogus"]}}"#
        )
        .as_bytes(),
    );
    assert!(body.contains(r#""code":-32602"#), "got {body}");
}
