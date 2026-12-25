use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn seeded_server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let mut slot_val = [0u8; 32];
    slot_val[31] = 0x42;
    // Slot zero holds a nonzero value, so reading it shows in the result.
    backend.state.sstore([0x22; 20], [0u8; 32], slot_val);
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

/// #115's string parser 0x29fe3b0, interpreted on these texts, returns Ok(0)
/// for text without digits and an error for a character that is not a digit.
#[test]
fn digit_less_storage_slot_text_reads_slot_zero() {
    let mut srv = seeded_server();
    let contract = format!("0x{}", "22".repeat(20));
    let zero = format!(r#""result":"0x{}42""#, "00".repeat(31));
    for (slot, want) in [
        ("", zero.as_str()),
        ("0x", &zero),
        ("0X", &zero),
        ("0o", &zero),
        ("0b", &zero),
        ("_", &zero),
        ("0x_", &zero),
        ("0x0", &zero),
        ("0", &zero),
        ("0b0", &zero),
        ("zz", r#""code":-32602"#),
        ("0xzz", r#""code":-32602"#),
    ] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["{contract}","{slot}","latest"]}}"#
        );
        let (code, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(code, 200);
        assert!(body.contains(want), "slot={slot:?} got {body}");
    }
}
