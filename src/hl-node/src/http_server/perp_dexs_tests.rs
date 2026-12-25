use super::*;
use crate::perp_ledger::PerpMarket;
use dex_registry::{registry::Pdi, schema::DexMetadata};
use node115_orderbook::Books;

#[test]
fn perp_dexs_matches_the_configured_exchange_and_never_counts_markets() {
    let dir = std::env::temp_dir().join(format!("hl-perp-dexs-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    let state = ServerState {
        vault_summaries: VaultSummaries::default(),
        engine: Arc::new(RwLock::new(engine)),
        serve_info: true,
        serve_evm_rpc: false,
        shutdown: Arc::new(AtomicBool::new(false)),
        evm_router: MethodRouter::new(),
        evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
        info_limiter: Mutex::new(InfoRequestRateLimiter::new(600, 60_000)),
        started_at: Instant::now(),
    };
    let ask = || {
        let req = Request {
            method: "POST".into(),
            path: INFO_HTTP_PATH.into(),
            content_type: Some("application/json".into()),
            body: Some(br#"{"type":"perpDexs"}"#.to_vec()),
        };
        dispatch_request(&req, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), &state).unwrap()
    };
    assert_eq!(ask().0, 500);
    for name in ["ONE", "TWO", "THREE"] {
        state
            .engine
            .write()
            .unwrap()
            .perps_mut()
            .markets
            .push(PerpMarket {
                name: name.into(),
                sz_decimals: 2,
                margin_table: 7,
                oracle_px: 10_000,
                mark_px: 10_000,
            });

        // Exercise the real ledger-to-registry projection on a copy. A future
        // second DEX must change the response and the supported-state guard.
        let mut ledger = state.engine.read().unwrap().perps().clone();
        ledger
            .with_exchange(&mut Books::new(), |venue, _, _| {
                let registry = &venue.ex.dex_registry;
                assert_eq!(registry.len(), 1);
                let slot = registry.get(Pdi::MAIN).unwrap();
                assert!(matches!(slot.metadata, DexMetadata::Main { .. }));
                Ok(())
            })
            .unwrap();

        let root = state.engine.read().unwrap().abci_state_root();
        assert_eq!(ask(), (200, "OK", "[null]".to_string()));
        assert_eq!(root, state.engine.read().unwrap().abci_state_root());
    }
    state.engine.write().unwrap().perps_mut().markets.clear();
    assert_eq!(ask().0, 500);
    drop(state);
    std::fs::remove_dir_all(dir).unwrap();
}
