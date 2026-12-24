//! `eth_getStorageAt` with a digit-less slot string (`""`, `"0x"`, `"_"`):
//! that is not slot zero. A client serializing an unset slot must get
//! `-32602 Invalid params`, not the value stored at slot 0.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal,
};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let mut value = [0u8; 32];
    value[31] = 0x2a;
    backend.state.sstore([0xa0; 20], [0u8; 32], value);
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(1, 1, 1.0, 1.0))
}

fn call(slot_json: &str) -> JsonVal {
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["0x{}","{slot_json}","latest"]}}"#,
        "a0".repeat(20)
    );
    let (_, reply) = server().handle_http_body(body.as_bytes());
    parse_json(&reply).expect("reply JSON")
}

#[test]
fn digit_less_slot_string_is_not_slot_zero() {
    for slot in ["", "0x", "0X", "0b", "0o", "_", "0x_", "0b__"] {
        let reply = call(slot);
        let error = reply
            .get_field("error")
            .unwrap_or_else(|| panic!("slot {slot:?} must be invalid params, got {reply:?}"));
        assert_eq!(
            error.get_field("message").and_then(JsonVal::as_str),
            Some("Invalid params"),
            "slot {slot:?}"
        );
    }
    // Explicit zero in every accepted grammar still reads slot 0.
    for slot in ["0", "0x0", "0b0", "0o0"] {
        let reply = call(slot);
        assert_eq!(
            reply.get_field("result").and_then(JsonVal::as_str),
            Some("0x000000000000000000000000000000000000000000000000000000000000002a"),
            "slot {slot:?}"
        );
    }
}
