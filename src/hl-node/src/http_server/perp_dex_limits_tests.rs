use super::*;
use crate::perp_ledger::PerpMarket;
use dex_registry::{registry::Pdi, schema::DexMetadata};
use node115_orderbook::Books;

#[test]
fn perp_dex_limits_distinguishes_main_from_a_failed_lookup() {
    let dir = std::env::temp_dir().join(format!("hl-perp-dex-limits-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let state = ServerState {
        vault_summaries: VaultSummaries::default(),
        engine: Arc::new(RwLock::new(
            NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap(),
        )),
        serve_info: true,
        serve_evm_rpc: false,
        shutdown: Arc::new(AtomicBool::new(false)),
        evm_router: MethodRouter::new(),
        evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
        info_limiter: Mutex::new(InfoRequestRateLimiter::new(1_200, 60_000)),
        started_at: Instant::now(),
    };
    let ask = |body: &str| {
        let req = Request {
            method: "POST".into(),
            path: INFO_HTTP_PATH.into(),
            content_type: Some("application/json".into()),
            body: Some(body.as_bytes().to_vec()),
        };
        dispatch_request(&req, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), &state)
    };
    let main = r#"{"type":"perpDexLimits","dex":""}"#;
    assert_eq!(ask(main).unwrap().0, 500);

    state
        .engine
        .write()
        .unwrap()
        .perps_mut()
        .markets
        .push(PerpMarket {
            name: "XYZ".into(),
            sz_decimals: 3,
            margin_table: 9,
            oracle_px: 121,
            mark_px: 120,
        });
    let mut ledger = state.engine.read().unwrap().perps().clone();
    let unknown = ["XYZ", "ALL_DEXS", "main", " ", "a:b"];
    ledger
        .with_exchange(&mut Books::new(), |venue, _, _| {
            let registry = &venue.ex.dex_registry;
            assert_eq!(registry.pdi_by_name(""), Some(Pdi::MAIN));
            assert!(matches!(
                registry.get(Pdi::MAIN).unwrap().metadata,
                DexMetadata::Main { .. }
            ));
            for dex in unknown {
                assert_eq!(registry.pdi_by_name(dex), None);
            }
            Ok(())
        })
        .unwrap();

    let root = state.engine.read().unwrap().abci_state_root();
    for bad in [
        r#"{"type":"perpDexLimits"}"#,
        r#"{"type":"perpDexLimits","dex":null}"#,
        r#"{"type":"perpDexLimits","dex":0}"#,
    ] {
        assert_eq!(ask(bad).unwrap_err().status().0, 422);
    }
    for dex in unknown {
        let reply = ask(&format!(r#"{{"type":"perpDexLimits","dex":"{dex}"}}"#)).unwrap();
        assert_eq!(reply.0, 500);
    }
    assert_eq!(ask(main).unwrap(), (200, "OK", "null".to_string()));
    assert_eq!(root, state.engine.read().unwrap().abci_state_root());
    state.engine.write().unwrap().perps_mut().markets.clear();
    assert_eq!(ask(main).unwrap().0, 500);
    drop(state);
    std::fs::remove_dir_all(dir).unwrap();
}
