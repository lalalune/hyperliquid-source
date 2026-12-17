// Compiled after an unmodified copy of src/hl-node/src/http_server.rs in a
// temporary Cargo integration test. Only the test below is run. No listeners.
use hl_node::engine;

#[test]
fn query_link_probe() {
    use info_api::handler::{InfoApiServer, InfoStateSnapshot, PerpClearinghouseSummary};
    use info_api::request::ALL_INFO_REQUEST_KINDS;
    use serde_json::Value;

    let out = std::path::PathBuf::from(std::env::var_os("INFO_QUERY_OUT").unwrap());
    let dir = out.join("synthetic");
    std::fs::create_dir(&dir).unwrap();
    let eng = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap(),
    ));
    let mut snap = InfoStateSnapshot::new(ChainName::Local, 73, 81);
    snap.clearinghouse_states.insert(
        [17; 20],
        PerpClearinghouseSummary {
            account_value: "42.0".into(),
            total_ntl_pos: "7.0".into(),
            total_raw_usd: "35.0".into(),
            withdrawable: "31.0".into(),
            time: 999,
        },
    );
    let mut model = InfoApiServer::new(snap);
    let local = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let mut bodies = String::new();
    let mut rows = String::from("index\twire\tintegrated_keys\tmodel_keys\n");
    let keys = |v: &Value| match v {
        Value::Object(fields) => {
            let mut names: Vec<_> = fields.keys().map(String::as_str).collect();
            names.sort_unstable();
            names.join(",")
        }
        Value::Array(_) => "[]".to_string(),
        _ => "scalar".to_string(),
    };
    for (index, kind) in ALL_INFO_REQUEST_KINDS.iter().enumerate() {
        let wire = kind.as_wire_name();
        let req = serde_json::json!({
            "type": wire, "user": format!("0x{}", "11".repeat(20)),
            "builder": format!("0x{}", "22".repeat(20))
        })
        .to_string();
        assert_eq!(parse_info_request_kind(req.as_bytes()), Ok(*kind));
        let (status, _, integrated) = handle_info_request(req.as_bytes(), local, &eng);
        let isolated = model.handle_post(local, req.as_bytes(), 0.005);
        assert_eq!((status, isolated.status), (200, 200));
        let a: Value = serde_json::from_str(&integrated).unwrap();
        let b: Value = serde_json::from_str(&isolated.body).unwrap();
        if *kind == InfoRequestKind::MaxMarketOrderNtls {
            std::fs::write(out.join("integrated.json"), &integrated).unwrap();
            std::fs::write(out.join("model.json"), &isolated.body).unwrap();
            println!(
                "maxMarketOrderNtls integrated={integrated} model={}",
                isolated.body
            );
        }
        if *kind == InfoRequestKind::ClearinghouseState {
            assert_eq!(b["marginSummary"]["totalNtlPos"], "7.0");
            assert_eq!(a["assetPositions"], serde_json::json!([]));
            assert_eq!(b["assetPositions"], serde_json::json!([]));
            println!("clearinghouseState integrated={a} model={b}");
        }
        bodies.push_str(&format!(
            "{index}\t{wire}\t{integrated}\t{}\n",
            isolated.body
        ));
        rows.push_str(&format!("{index}\t{wire}\t{}\t{}\n", keys(&a), keys(&b)));
        assert_eq!(model.active_snapshot_readers(), 0);
    }
    let invalid = br#"{"type":"userStarState!"}"#;
    assert!(parse_info_request_kind(invalid).is_err());
    assert_eq!(handle_info_request(invalid, local, &eng).0, 400);
    assert_eq!(model.handle_post(local, invalid, 0.0).status, 422);
    let remote = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    let snapshot = br#"{"type":"fileSnapshot"}"#;
    assert_eq!(handle_info_request(snapshot, remote, &eng).0, 403);
    assert_eq!(model.handle_post(remote, snapshot, 0.0).status, 403);
    std::fs::write(out.join("bodies.tsv"), bodies).unwrap();
    std::fs::write(out.join("handler-keys.tsv"), rows).unwrap();
}
