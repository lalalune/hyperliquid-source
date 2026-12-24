use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn seeded_server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let mut slot_val = [0u8; 32];
    slot_val[31] = 0x42;
    // Slot zero holds a nonzero value, so a digit-less slot text that
    // silently decodes to zero is observable in the result.
    backend.state.sstore([0x22; 20], [0u8; 32], slot_val);
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

#[test]
fn digit_less_storage_slot_text_is_invalid_params_not_slot_zero() {
    let mut srv = seeded_server();
    let contract = format!("0x{}", "22".repeat(20));
    for slot in ["", "0x", "0X", "0o", "0b", "_", "0x_"] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["{contract}","{slot}","latest"]}}"#
        );
        let (code, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(code, 200);
        assert!(
            body.contains(r#""code":-32602"#),
            "slot={slot:?} must be invalid params, got {body}"
        );
    }
    // Explicit zero spellings still read slot zero.
    for slot in ["0x0", "0", "0b0"] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getStorageAt","params":["{contract}","{slot}","latest"]}}"#
        );
        let (code, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(code, 200);
        assert!(
            body.contains(&format!(r#""result":"0x{}42""#, "00".repeat(31))),
            "slot={slot:?} got {body}"
        );
    }
}
