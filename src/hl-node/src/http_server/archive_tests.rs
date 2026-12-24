//! Missing EVM archive rows and present rows with no logs have different
//! replies. See RE-012-i11361-pair23-A-block-and-refusals. EVM blocks have their own
//! numbers from 1, whatever the L1 height is (RE-012-i11361-evm-head).
use super::*;
use crate::engine::NodeBlock;
use evm::{ExecutorConfig, HyperEvmSpecId};
use serde_json::{Value, json};

fn server(engine: NodeEngine) -> ServerState {
    let mut router = MethodRouter::new();
    for method in [
        "eth_getBlockByNumber",
        "eth_getBlockByHash",
        "eth_getBlockReceipts",
        "eth_feeHistory",
        "eth_getLogs",
    ] {
        router.register(method, method).unwrap();
    }
    ServerState {
        vault_summaries: VaultSummaries::default(),
        engine: Arc::new(RwLock::new(engine)),
        evm_router: router,
        evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
        info_limiter: Mutex::new(InfoRequestRateLimiter::default()),
        started_at: Instant::now(),
        serve_info: false,
        serve_evm_rpc: true,
        shutdown: Arc::new(AtomicBool::new(false)),
    }
}

fn rpc(state: &ServerState, method: &str, params: Value) -> String {
    let body = json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params});
    let (status, _, reply) = handle_evm_rpc(&serde_json::to_vec(&body).unwrap(), state);
    assert_eq!(status, 200);
    reply
}

fn advance(state: &ServerState, height: u64) {
    state
        .engine
        .write()
        .unwrap()
        .apply_block(NodeBlock {
            height,
            round: height * 2,
            proposer_id: 1,
            tx_payload: vec![],
            evm_kvs_writes: vec![],
        })
        .unwrap();
}

const BAD_RANGE: &str =
    r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"invalid block range"}}"#;
const EMPTY: &str = r#"{"jsonrpc":"2.0","id":7,"result":[]}"#;
const NULL: &str = r#"{"jsonrpc":"2.0","id":7,"result":null}"#;

fn missing_block(height: u64) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":7,"error":{{"code":-32603,"message":"invalid block height: {height}"}}}}"#
    )
}

#[test]
fn local_digests_do_not_satisfy_block_reads() {
    let dir = std::env::temp_dir().join(format!("hl-rpc-digest-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let state = server(NodeEngine::inspect(ChainName::Local, &dir).unwrap());
    std::fs::remove_dir(dir).unwrap();
    advance(&state, 1);
    for height in [0, 1] {
        let engine = state.engine.read().unwrap();
        let digest = engine.block_digest_at_height(height).unwrap();
        assert!(engine.evm_block_at(height).is_none());
        drop(engine);
        assert_eq!(
            rpc(
                &state,
                "eth_getBlockByHash",
                json!([format_hex_32(&digest), false])
            ),
            NULL
        );
    }
    for full in [false, true] {
        for (selector, height) in [
            ("earliest", 0),
            ("0x0", 0),
            ("latest", 0),
            ("finalized", 0),
            ("safe", 0),
            ("0x1", 1),
            ("0xffffffffffffffff", u64::MAX),
        ] {
            assert_eq!(
                rpc(&state, "eth_getBlockByNumber", json!([selector, full])),
                missing_block(height),
                "{selector} {full}"
            );
        }
        assert_eq!(
            rpc(&state, "eth_getBlockByNumber", json!(["pending", full])),
            NULL
        );
    }
}

#[test]
fn empty_archive_is_a_missing_range_even_at_the_head() {
    let dir = std::env::temp_dir().join(format!("hl-rpc-empty-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let state = server(NodeEngine::inspect(ChainName::Local, &dir).unwrap());
    std::fs::remove_dir(dir).unwrap();
    assert_eq!(rpc(&state, "eth_getLogs", json!([{}])), BAD_RANGE);
    advance(&state, 1);
    assert_eq!(rpc(&state, "eth_getLogs", json!([{}])), BAD_RANGE);
    assert_eq!(
        rpc(
            &state,
            "eth_getLogs",
            json!([{"fromBlock":"0x1","toBlock":"0x1"}])
        ),
        BAD_RANGE
    );
}

#[test]
fn sparse_archive_keeps_present_and_missing_reads_distinct_across_restart() {
    let dir = std::env::temp_dir().join(format!("hl-rpc-sparse-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let state = server(NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap());
    advance(&state, 1);
    advance(&state, 2);
    let hash = {
        let mut engine = state.engine.write().unwrap();
        engine
            .build_small_evm_block_and_apply_l1_effects(
                1_700_000_002,
                100_000_000,
                HyperEvmSpecId::Prague,
                ExecutorConfig::default(),
                &[],
                None,
                &|_, _| false,
                &mut Vec::new(),
            )
            .unwrap();
        assert_eq!((engine.latest_height(), engine.evm_head()), (2, 1));
        let hash = engine.evm_block_at(1).unwrap().hash;
        assert_ne!(hash, engine.block_digest_at_height(1).unwrap());
        format_hex_32(&hash)
    };
    let read = |s: &ServerState| {
        let block = rpc(s, "eth_getBlockByNumber", json!(["latest", false]));
        assert_eq!(block, rpc(s, "eth_getBlockByHash", json!([hash, false])));
        let payload = serde_json::from_str::<Value>(&block).unwrap();
        assert_eq!(payload["result"]["hash"], hash);
        assert_eq!(payload["result"]["number"], "0x1");
        assert_eq!(payload["result"]["transactions"], json!([]));
        for height in [0, 2] {
            let selector = format!("{height:#x}");
            assert_eq!(
                rpc(s, "eth_getBlockByNumber", json!([selector, true])),
                missing_block(height)
            );
            assert_eq!(
                rpc(s, "eth_getBlockReceipts", json!([selector])),
                missing_block(height)
            );
        }
        assert_eq!(rpc(s, "eth_getBlockReceipts", json!(["latest"])), EMPTY);
        assert_eq!(rpc(s, "eth_getLogs", json!([{}])), EMPTY);
        assert_eq!(
            rpc(
                s,
                "eth_getLogs",
                json!([{"fromBlock":"0x0","toBlock":"0x1"}])
            ),
            BAD_RANGE
        );
        assert_eq!(
            rpc(s, "eth_feeHistory", json!([2, "latest", []])),
            BAD_RANGE
        );
        let fee = rpc(s, "eth_feeHistory", json!([1, "latest", []]));
        assert_eq!(
            serde_json::from_str::<Value>(&fee).unwrap()["result"]["oldestBlock"],
            "0x1"
        );
        (block, fee)
    };
    let before = read(&state);
    state.engine.write().unwrap().persist_checkpoint().unwrap();
    drop(state);
    let restored = server(NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap());
    assert_eq!(read(&restored), before);
    drop(restored);
    std::fs::remove_dir_all(dir).unwrap();
}
