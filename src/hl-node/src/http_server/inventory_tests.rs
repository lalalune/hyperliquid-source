//! What each of the 55 `/info` types and 29 EVM methods answers on an engine without state and on
//! one with it, against the table of `RE-012-i11361-request-inventory`. A changed answer changes a
//! row there. To write the measured table, run this test and take `measured` from its message.

use super::*;
use crate::engine::NodeBlock;
use crate::leverage::Choice;
use crate::perp_ledger::PerpMarket;
use crate::trades::Trading;
use evm::{ExecutorConfig, HyperEvmSpecId};
use serde_json::{Value, json};

const TABLE: &str = include_str!("../../../../research/work-items/RE-012-i11361-request-inventory/inventory.tsv");
/// Holds a position in `Trading::sample`.
const HOLDER: &str = "0x5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d";
const STRANGER: &str = "0x0101010101010101010101010101010101010101";

fn state(name: &str) -> (ServerState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("hl-inventory-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let mut evm_router = MethodRouter::new();
    for method in EVM_RPC_CORE_METHODS.into_iter().chain(EVM_RPC_EXTRA_METHODS).chain([EVM_RPC_WRITE_FORWARD_METHOD]) {
        evm_router.register(method, method).unwrap();
    }
    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    let state = ServerState {
        vault_summaries: VaultSummaries::default(),
        engine: Arc::new(RwLock::new(engine)),
        serve_info: true,
        serve_evm_rpc: true,
        shutdown: Arc::new(AtomicBool::new(false)),
        evm_router,
        evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
        info_limiter: Mutex::new(InfoRequestRateLimiter::default()),
        started_at: Instant::now(),
    };
    (state, dir)
}

/// A market with trades, and one EVM block without transactions.
fn load(state: &ServerState) {
    let mut engine = state.engine.write().unwrap();
    let block =
        NodeBlock { height: 1, round: 2, proposer_id: 1, tx_payload: vec![], evm_kvs_writes: vec![] };
    engine.apply_block(block).unwrap();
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
    let mut perps = engine.perps_mut();
    perps.markets.push(PerpMarket {
        name: "ABC".into(),
        sz_decimals: 2,
        margin_table: 5,
        oracle_px: 10_000,
        mark_px: 10_000,
    });
    perps.trading = Some(Trading::sample());
    // The users of the two positions in the sample, `HOLDER` first.
    for user in [[0x5d; 20], [0x5e; 20]] {
        perps.leverages.insert((user, 0), Choice { is_cross: false, leverage: 5, margin_table: 5 });
    }
}

fn info(state: &ServerState, peer: [u8; 4], body: &Value) -> String {
    let request = Request {
        method: "POST".into(),
        path: INFO_HTTP_PATH.into(),
        content_type: Some("application/json".into()),
        body: Some(serde_json::to_vec(body).unwrap()),
    };
    let (status, _, reply) = dispatch_request(&request, peer.into(), state).unwrap();
    match (status, reply.as_str()) {
        (200, "null") => "null",
        (200, _) => "answer",
        (500, "null") => "refused",
        // The own text of `hl-node`: it does not have the state, or cannot tell what #115 answers.
        (500, _) if serde_json::from_str::<Value>(&reply).unwrap()["error"].is_string() => {
            println!("missing {body} {reply}");
            "missing"
        }
        _ => panic!("{body}: {status} {reply}"),
    }
    .into()
}

/// The members of a request after `type`, `user` and `dex`.
fn members(name: &str, dir: &std::path::Path) -> Value {
    match name {
        "fileSnapshot" => json!({
            "request": {"type": "referrerStates"}, "outPath": dir.join("out.json"), "includeHeightInOutput": true
        }),
        "outcomeDeployerLimits" => json!({"venue": "abc"}),
        "activeAssetData" | "perpAnnotation" => json!({"coin": "ABC"}),
        "maxBuilderFee" => json!({"builder": STRANGER}),
        "marginTable" => json!({"id": 5}),
        "borrowLendReserveState" | "tokenAnnotation" | "aqav2InterestHistory" => json!({"token": 0}),
        "settledOutcome" => json!({"outcome": 0}),
        "settledQuestion" => json!({"question": 0}),
        _ => json!({}),
    }
}

fn info_row(kind: InfoRequestKind, empty: &ServerState, loaded: &ServerState, dir: &std::path::Path) -> String {
    let name = kind.as_wire_name();
    // Only a local client gets a file. The others have an address for each type, so that the limit
    // of `hl-node` on the requests of one address does not count here.
    let index = info_api::request::ALL_INFO_REQUEST_KINDS.iter().position(|other| *other == kind).unwrap();
    let peer = if name == "fileSnapshot" { [127, 0, 0, 1] } else { [10, 0, 0, index as u8] };
    let body = |user: Option<&str>, dex: Option<&str>| {
        let mut body = members(name, dir);
        body["type"] = name.into();
        if let Some(user) = user {
            body["user"] = user.into();
        }
        if let Some(dex) = dex {
            body["dex"] = dex.into();
        }
        body
    };
    let reads = |body: &Value| info_request::read(Some("application/json"), &serde_json::to_vec(body).unwrap()).ok();
    // A member that a type does not have is ignored by the reader, so the request is the same.
    let plain = reads(&body(Some(HOLDER), Some(""))).unwrap_or_else(|| panic!("{name}"));
    let has_user = reads(&body(Some(STRANGER), Some(""))) != Some(plain.clone());
    let has_dex = reads(&body(Some(HOLDER), Some("abc"))) != Some(plain);
    let other = |has: bool, body: Value| if has { info(loaded, peer, &body) } else { "-".into() };
    [
        "info".to_owned(),
        name.to_owned(),
        info(empty, peer, &body(Some(HOLDER), Some(""))),
        info(loaded, peer, &body(Some(HOLDER), Some(""))),
        other(has_user, body(Some(STRANGER), Some(""))),
        other(has_dex, body(Some(HOLDER), Some("abc"))),
    ]
    .join("\t")
}

fn evm(state: &ServerState, method: &str, params: &Value) -> String {
    let body = json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params});
    let (status, _, reply) = handle_evm_rpc(&serde_json::to_vec(&body).unwrap(), state);
    assert_eq!(status, 200);
    let reply: Value = serde_json::from_str(&reply).unwrap();
    match reply.get("result") {
        Some(Value::Null) => "null".into(),
        Some(_) => "answer".into(),
        None => reply["error"]["code"].to_string(),
    }
}

/// Parameters for the latest block, for the hash of block 1, and for something that is not there.
fn evm_row(method: &str, empty: &ServerState, loaded: &ServerState, hash: &str) -> String {
    let none = format!("0x{}", "11".repeat(32));
    let by_hash = |more: Option<Value>| {
        let with = |hash: &str| Value::Array([Some(json!(hash)), more.clone()].into_iter().flatten().collect());
        (with(hash), Some(with(&none)))
    };
    let by_number = |more: Option<Value>| {
        let with = |number: &str| Value::Array([Some(json!(number)), more.clone()].into_iter().flatten().collect());
        (with("latest"), Some(with("0x9")))
    };
    let (params, missing) = match method {
        "eth_call" | "eth_estimateGas" => (json!([{"to": STRANGER}, "latest"]), Some(json!([{"to": STRANGER}, "0x9"]))),
        "eth_feeHistory" => (json!([1, "latest", []]), Some(json!([1, "0x9", []]))),
        "eth_getBalance" | "eth_getCode" | "eth_getTransactionCount" => by_number(None).after(STRANGER),
        "eth_getStorageAt" => (json!([STRANGER, "0x0", "latest"]), Some(json!([STRANGER, "0x0", "0x9"]))),
        "eth_usingBigBlocks" => (json!([STRANGER]), None),
        "eth_getBlockByHash" => by_hash(Some(json!(true))),
        "eth_getBlockTransactionCountByHash" | "eth_getSystemTxsByBlockHash" => by_hash(None),
        "eth_getTransactionByBlockHashAndIndex" => by_hash(Some(json!("0x0"))),
        "eth_getTransactionByHash" | "eth_getTransactionReceipt" => (json!([none]), None),
        "eth_getBlockByNumber" => by_number(Some(json!(true))),
        "eth_getBlockReceipts" | "eth_getBlockTransactionCountByNumber" | "eth_getSystemTxsByBlockNumber" => {
            by_number(None)
        }
        "eth_getTransactionByBlockNumberAndIndex" => by_number(Some(json!("0x0"))),
        "eth_getLogs" => (json!([{}]), Some(json!([{"fromBlock": "0x9", "toBlock": "0x9"}]))),
        "eth_sendRawTransaction" => (json!(["0xdeadbeef"]), None),
        _ => (json!([]), None),
    };
    let missing = missing.map_or("-".into(), |params| evm(loaded, method, &params));
    ["evm".to_owned(), method.to_owned(), evm(empty, method, &params), evm(loaded, method, &params), "-".into(), missing]
        .join("\t")
}

trait Address {
    fn after(self, address: &str) -> Self;
}

/// The account reads have the address before the block.
impl Address for (Value, Option<Value>) {
    fn after(self, address: &str) -> Self {
        let first = |params: Value| json!([address, params[0]]);
        (first(self.0), self.1.map(first))
    }
}

#[test]
fn every_request_type_and_method_answers_as_the_inventory_says() {
    let (empty, empty_dir) = state("empty");
    let (loaded, loaded_dir) = state("loaded");
    load(&loaded);
    let hash = format_hex_32(&loaded.engine.read().unwrap().evm_block_at(1).unwrap().hash);
    let mut measured = Vec::new();
    for kind in info_api::request::ALL_INFO_REQUEST_KINDS {
        measured.push(info_row(kind, &empty, &loaded, &loaded_dir));
    }
    for method in EVM_RPC_CORE_METHODS.into_iter().chain(EVM_RPC_EXTRA_METHODS).chain([EVM_RPC_WRITE_FORWARD_METHOD]) {
        measured.push(evm_row(method, &empty, &loaded, &hash));
    }
    assert_eq!(measured.len(), 55 + 29);
    // The first six columns are measured; the others name the evidence.
    let table: Vec<String> =
        TABLE.lines().skip(1).map(|row| row.split('\t').take(6).collect::<Vec<_>>().join("\t")).collect();
    assert_eq!(measured, table, "measured:\n{}\n", measured.join("\n"));
    drop((empty, loaded));
    std::fs::remove_dir_all(empty_dir).unwrap();
    std::fs::remove_dir_all(loaded_dir).unwrap();
}
