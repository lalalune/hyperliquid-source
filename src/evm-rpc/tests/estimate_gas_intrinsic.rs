use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn estimate(params: &str) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_estimateGas","params":[{params}]}}"#
    );
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

#[test]
fn estimate_covers_calldata_intrinsic_gas() {
    // ERC-20 transfer(address,uint256) calldata: 68 bytes, 42 zero and
    // 26 nonzero, so tokens = 42 + 4 * 26 = 146. Intrinsic initial gas is
    // 21_000 + 4 * 146 = 21_584 and the EIP-7623 floor is
    // 21_000 + 10 * 146 = 22_460 (0x57bc); a flat 21_000 estimate is below
    // both and would run out of gas if used as the limit.
    let data = format!(
        "0xa9059cbb{}{}{:064x}",
        "00".repeat(12),
        "11".repeat(20),
        1000u64
    );
    let to = format!("0x{}", "22".repeat(20));
    let response = estimate(&format!(r#"{{"to":"{to}","data":"{data}"}}"#));
    assert!(response.contains(r#""result":"0x57bc""#), "got {response}");
}

#[test]
fn estimate_without_data_is_unchanged() {
    let to = format!("0x{}", "22".repeat(20));
    let response = estimate(&format!(r#"{{"to":"{to}"}}"#));
    assert!(response.contains(r#""result":"0x5208""#), "got {response}");

    // Empty create: 21_000 + 32_000 = 53_000 (0xcf08).
    let response = estimate("{}");
    assert!(response.contains(r#""result":"0xcf08""#), "got {response}");
}
