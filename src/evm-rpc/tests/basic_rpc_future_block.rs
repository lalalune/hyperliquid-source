use evm::{EvmAccountRecord, SMALL_BLOCK_GAS_LIMIT};
use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock};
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
    backend.insert_block(RpcBlock {
        number: 2,
        hash: [0xb2; 32],
        parent_hash: [0xb1; 32],
        timestamp: 1_700_000_003,
        is_big_block: false,
        gas_limit: SMALL_BLOCK_GAS_LIMIT,
        gas_used: 0,
        base_fee_per_gas: 200_000_000,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![],
        system_transactions: vec![],
    });
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

#[test]
fn basic_state_reads_ignore_the_block_number() {
    let mut srv = seeded_server();
    let user = format!("0x{}", "11".repeat(20));
    let contract = format!("0x{}", "22".repeat(20));

    // Head is block 2. #115 decodes the block and never reads it (0x2a2b8b0,
    // 0x2a25520, 0x2a2c220; RE-012-i11361-simulation-context), so a height
    // above the head still answers with the current state.
    for (id, method, addr, expected) in [
        (1, "eth_getBalance", &user, r#""result":"0x12345678""#),
        (2, "eth_getTransactionCount", &user, r#""result":"0x7""#),
        (3, "eth_getCode", &contract, r#""result":"0x602a6000f3""#),
    ] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":["{addr}","0x3"]}}"#
        );
        let (status, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(status, 200);
        assert!(body.contains(expected), "{method} future block: {body}");
    }

    // Head itself and the named selectors still answer current state.
    for (id, tag, expected) in [
        (4, "0x2", r#""result":"0x12345678""#),
        (5, "latest", r#""result":"0x12345678""#),
        (6, "pending", r#""result":"0x12345678""#),
        (7, "earliest", r#""result":"0x12345678""#),
    ] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"eth_getBalance","params":["{user}","{tag}"]}}"#
        );
        let (status, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(status, 200);
        assert!(body.contains(expected), "{tag}: {body}");
    }
}
