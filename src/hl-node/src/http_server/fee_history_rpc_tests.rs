use super::*;

#[test]
fn fee_history_requests_reach_empty_invalid_and_historical_branches() {
    let dir = std::env::temp_dir().join(format!("hl-fee-history-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    let mut router = MethodRouter::new();
    router.register("eth_feeHistory", "eth_feeHistory").unwrap();
    let state = ServerState {
        vault_summaries: VaultSummaries::default(),
        engine: Arc::new(RwLock::new(engine)),
        serve_info: false,
        serve_evm_rpc: true,
        shutdown: Arc::new(AtomicBool::new(false)),
        evm_router: router,
        evm_limiter: Mutex::new(ExpensiveCallLimiter::new(1, 1, 1.0, 1.0)),
        info_limiter: Mutex::new(InfoRequestRateLimiter::default()),
        started_at: Instant::now(),
    };
    let cases = [
        (
            r#"[0,"latest",[70,1]]"#,
            r#""result":{"gasUsedRatio":[],"oldestBlock":"0x0"}"#,
        ),
        (
            r#"{"blockCount":"0o0","newest_block":"earliest"}"#,
            r#""result":{"gasUsedRatio":[],"oldestBlock":"0x0"}"#,
        ),
        (
            r#"[]"#,
            r#""error":{"code":-32602,"message":"Invalid params","data":"No more params"}"#,
        ),
        (
            r#"[1,"pending"]"#,
            r#""error":{"code":-32602,"message":"invalid block range"}"#,
        ),
        (
            r#"[1,"pending",[70,1]]"#,
            r#""error":{"code":-32602,"message":"invalid reward percentiles"}"#,
        ),
        (
            r#"[0,"latest",["no"]]"#,
            r#""error":{"code":-32602,"message":"Invalid params"}"#,
        ),
        (
            r#"[5,"latest",[]]"#,
            r#""error":{"code":-32602,"message":"invalid block range"}"#,
        ),
    ];
    let replies = cases.map(|(params, expected)| {
        let body = format!(
            r#"{{"jsonrpc":"2.0","method":"eth_feeHistory","id":"history","params":{params}}}"#
        );
        (handle_evm_rpc(body.as_bytes(), &state), expected)
    });
    drop(state);
    std::fs::remove_dir_all(dir).unwrap();
    for ((status, _, body), expected) in replies {
        assert_eq!(status, 200);
        assert_eq!(
            body,
            format!(r#"{{"jsonrpc":"2.0","id":"history",{expected}}}"#)
        );
    }
}
