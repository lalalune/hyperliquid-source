

/// 0x55f5df9 calls 0x4479590 directly. The request belongs to the
/// destination, while the signer pays the full cost.
#[test]
fn reserve_weight_uses_fee_routes_and_persists_the_request_budget() {
    use action_wire::user::L1Action;
    use node115_abci::state::named_checkpoint_typed::decode_named_checkpoint;

    let mut net = Net::new("reserve-weight");
    net.stake(&[(A, 1), (B, 2)]);
    let state = decode_named_checkpoint(include_bytes!(
        "../../../research/work-items/RE-012-i11358-state-file-clocks/clocks.rmp"
    )).unwrap();
    net.engine.load_locus_ust(&state.locus.ust);
    let owner = [0x91; 20];
    assert_eq!(net.engine.charged_weight(&owner), 10);
    let body = L1Action::ReserveRequestWeight { weight: 25, destination: Some(owner) }
        .encode(ContainerMode::Map).unwrap();
    let (payer, result) = net.run(&body, false);
    assert_eq!(result, Ok(ActionResult::Applied));
    assert_eq!(net.engine.perps().balances[&payer], 2_987_500);
    assert_eq!(net.others(payer), [(SHARE, 3_125), (REST, 9_375)].into());
    assert_eq!(net.fee_value(), 6_250);
    let root = net.engine.abci_state_root();
    net.engine.persist_checkpoint().unwrap();
    drop(net.engine);

    let engine = NodeEngine::open_or_restore(ChainName::Testnet, &net.dir.0).unwrap();
    assert_eq!(engine.abci_state_root(), root);
    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    for (user, used, surplus) in [(payer, 1, 0), (owner, 0, 15), ([0xf0; 20], 0, 4_294_967_168u64)] {
        let body = format!(r#"{{"type":"userRateLimit","user":"{}"}}"#, format_hex_20(&user));
        let response = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(response.status_code, 200);
        assert_eq!(response.body, format!(
            r#"{{"cumVlm":"0.0","nRequestsUsed":{used},"nRequestsCap":10000,"nRequestsSurplus":{surplus}}}"#
        ));
    }
    server.stop();
}
