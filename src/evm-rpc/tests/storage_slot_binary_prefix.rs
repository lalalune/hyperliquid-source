use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn seeded_server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend
        .state
        .set_contract([0x22; 20], [0xaa; 32], vec![0x60, 0x2a, 0x60, 0x00, 0xf3]);
    // Slot 2^61, the value of the 64-character binary index "0b1" + 61 zeros.
    let mut slot = [0u8; 32];
    slot[24] = 0x20;
    let mut slot_val = [0u8; 32];
    slot_val[31] = 0x99;
    backend.state.sstore([0x22; 20], slot, slot_val);
    // Slot 5, read back through the fixed 64-digit hex forms below.
    let mut slot5 = [0u8; 32];
    slot5[31] = 0x05;
    let mut slot5_val = [0u8; 32];
    slot5_val[31] = 0x77;
    backend.state.sstore([0x22; 20], slot5, slot5_val);
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

fn get_storage_at(srv: &mut EvmRpcServer, index: &str) -> String {
    let contract = format!("0x{}", "22".repeat(20));
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["{contract}","{index}","latest"]}}"#
    );
    let (_, body) = srv.handle_http_body(req.as_bytes());
    body
}

#[test]
fn binary_prefixed_slot_index_is_not_read_as_fixed_hex() {
    let mut srv = seeded_server();
    let want = format!(r#""result":"0x{}99""#, "00".repeat(31));
    // Exactly 64 characters: these used to decode as the fixed hex word
    // 0x0b10... and silently read that unrelated (empty) slot.
    for index in [format!("0b1{}", "0".repeat(61)), format!("0B1{}", "0".repeat(61))] {
        assert_eq!(index.len(), 64);
        let body = get_storage_at(&mut srv, &index);
        assert!(body.contains(&want), "index={index} got={body}");
    }
    // A non-binary digit after the prefix is invalid params, not a hex word.
    let body = get_storage_at(&mut srv, &format!("0b2{}", "0".repeat(61)));
    assert!(body.contains(r#""code":-32602"#), "got={body}");
    // The fixed hex forms keep working: unprefixed and 0x-prefixed 64 digits.
    let want5 = format!(r#""result":"0x{}77""#, "00".repeat(31));
    for index in [format!("{}5", "0".repeat(63)), format!("0x{}5", "0".repeat(63))] {
        let body = get_storage_at(&mut srv, &index);
        assert!(body.contains(&want5), "index={index} got={body}");
    }
}
