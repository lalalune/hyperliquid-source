//! #115 service tag 0x39 becomes HTTP 500 and the JSON literal null. See
//! RE-012-i11361-pair23-B-api-dispatch and RE-015-i3921-dex-refusal-115.
//! These checks use the in-process HTTP dispatcher, without opening a socket.

use super::*;
use crate::perp_ledger::PerpMarket;
use serde_json::{Value, json};

const USER: &str = "0x2222222222222222222222222222222222222222";
const LOCAL: &str = "127.0.0.1";

fn fixture(name: &str) -> ServerState {
    let dir = std::env::temp_dir().join(format!("hl-refusal-{name}-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let engine = NodeEngine::inspect(ChainName::Local, &dir).unwrap();
    std::fs::remove_dir(dir).unwrap();
    ServerState {
        vault_summaries: VaultSummaries::default(),
        engine: Arc::new(RwLock::new(engine)),
        serve_info: true,
        serve_evm_rpc: false,
        shutdown: Arc::new(AtomicBool::new(false)),
        evm_router: MethodRouter::new(),
        evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
        info_limiter: Mutex::new(InfoRequestRateLimiter::new(10_000, 60_000)),
        started_at: Instant::now(),
    }
}

fn post(state: &ServerState, peer: &str, body: Value) -> Response {
    let req = Request {
        method: "POST".into(),
        path: INFO_HTTP_PATH.into(),
        content_type: Some("application/json".into()),
        body: Some(serde_json::to_vec(&body).unwrap()),
    };
    dispatch_request(&req, peer.parse().unwrap(), state).unwrap()
}

fn queries(dex: &str) -> [Value; 4] {
    [
        json!({"type": "meta", "dex": dex}),
        json!({"type": "marginTable", "dex": dex, "id": 7}),
        json!({"type": "clearinghouseState", "dex": dex, "user": USER}),
        json!({"type": "subAccounts", "dex": dex, "user": USER}),
    ]
}

fn refused() -> Response {
    (500, "Internal Server Error", "null".into())
}

#[test]
fn dex_length_precedes_registry_reads_but_local_unavailability_is_separate() {
    let state = fixture("length");
    for body in queries(&format!("{}x", "é".repeat(50))) {
        assert_eq!(post(&state, LOCAL, body.clone()), refused(), "{body}");
    }
    // Separate checks in the order readers precede the shared collector.
    for kind in ["openOrders", "frontendOpenOrders"] {
        let body = json!({"type": kind, "user": USER, "dex": "q".repeat(101)});
        assert_eq!(post(&state, LOCAL, body), refused(), "{kind}");
    }
    // No market has been configured. The local fallback remains diagnostic.
    for body in queries("") {
        let reply = post(&state, LOCAL, body.clone());
        assert_eq!(reply.0, 500, "{body}");
        assert!(
            serde_json::from_str::<Value>(&reply.2).unwrap()["error"].is_string(),
            "{body}"
        );
    }
}

#[test]
fn configured_main_refuses_unknown_dex_and_missing_table_without_inventing_state() {
    let state = fixture("main");
    state
        .engine
        .write()
        .unwrap()
        .perps_mut()
        .markets
        .push(PerpMarket {
            name: "ALPHA".into(),
            sz_decimals: 2,
            margin_table: 7,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
    for body in queries("") {
        assert_eq!(post(&state, LOCAL, body.clone()).0, 200, "{body}");
    }
    // The missing owner has a successful null response, distinct from a refusal.
    assert_eq!(
        post(&state, LOCAL, queries("")[3].clone()),
        (200, "OK", "null".into())
    );
    for dex in ["perp", "ALPHA", "ALL_DEXS", &"q".repeat(100)] {
        for body in queries(dex) {
            assert_eq!(post(&state, LOCAL, body.clone()), refused(), "{body}");
        }
    }
    // Built-in IDs end at 49. This engine has no custom tables.
    let table = |id: u32| post(&state, LOCAL, json!({"type": "marginTable", "id": id}));
    assert_eq!(
        table(49),
        (
            200,
            "OK",
            r#"{"description":"","marginTiers":[{"lowerBound":"0.0","maxLeverage":49}]}"#.into()
        )
    );
    for id in [50, 52, u32::MAX] {
        assert_eq!(table(id), refused());
    }

    // 0x2b7c4b0 checks the exact eight bytes before doing an ordinary lookup.
    for kind in ["openOrders", "frontendOpenOrders"] {
        let ask = |dex: &str| {
            post(
                &state,
                LOCAL,
                json!({"type": kind, "user": USER, "dex": dex}),
            )
        };
        assert_eq!(ask("ALL_DEXS"), (200, "OK", "[]".into()));
        for dex in ["ALL_DEX", "ALL_DEXSx", "all_dexs", "ALPHA"] {
            assert_eq!(ask(dex), refused(), "{kind} {dex}");
        }
    }
}

#[test]
fn snapshot_peer_check_precedes_path_length_and_both_variants_share_the_bound() {
    let state = fixture("path");
    for request in [
        json!({"type": "l4Snapshots", "includeUsers": false, "includeTriggerOrders": false}),
        json!({"type": "referrerStates"}),
    ] {
        let body = json!({
            "type": "fileSnapshot", "request": request,
            "outPath": format!("{}x", "é".repeat(50)), "includeHeightInOutput": false,
        });
        assert_eq!(
            post(&state, "198.51.100.2", body.clone()),
            (200, "OK", "null".into())
        );
        for peer in [LOCAL, "::1"] {
            assert_eq!(post(&state, peer, body.clone()), refused(), "{body}");
        }
    }
}
