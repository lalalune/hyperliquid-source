// Append in a temporary integration test after an unchanged http_server.rs.
use hl_node::engine;

#[test]
fn approved_builders_probe() {
    use info_api::handler::InfoApiServer;
    let out = std::path::PathBuf::from(std::env::var_os("INFO_QUERY_OUT").unwrap());
    let dir = out.join("approval-synthetic");
    std::fs::create_dir(&dir).unwrap();
    let cases = std::fs::read_to_string(out.join("cases.tsv")).unwrap();
    let mut data = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    let mut requests = Vec::new();
    let mut single = None;
    let mut full = None;
    let mut entries = 0;
    for line in cases.lines() {
        let mut row = line.split('\t');
        let owner = engine::parse_hex_20(row.next().unwrap()).unwrap();
        let keys: Vec<_> = row
            .next()
            .unwrap()
            .split(',')
            .filter(|&k| k != "-")
            .map(|k| engine::parse_hex_20(k).unwrap())
            .collect();
        let expected = row.next().unwrap();
        assert_eq!(row.next(), None);
        for (n, key) in keys.iter().rev().enumerate() {
            let fee = (n + 1) as f64 / 100_000.0;
            data.approve_builder_fee(owner, *key, fee).unwrap();
            entries += 1;
        }
        if keys.len() == 1 && single.is_none() {
            single = Some((owner, keys[0], expected));
        }
        if keys.len() == 10 {
            full = Some((owner, keys[0], expected));
        }
        requests.push((owner, expected));
    }
    assert_eq!((requests.len(), entries), (21, 100));
    let eng = Arc::new(RwLock::new(data));
    let local = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let model = || InfoApiServer::new(eng.read().unwrap().info_state_snapshot(0));
    let mut live = model();
    let mut discrepancies = [0; 4];
    let mut actual = String::new();
    let mut check = |server: &mut InfoApiServer, user: [u8; 20], wanted: &str| {
        let wire = format_hex_20(&user);
        let req = format!(r#"{{"type":"approvedBuilders","user":"{wire}"}}"#);
        let (status, _, integrated) = handle_info_request(req.as_bytes(), local, &eng);
        let isolated = server.handle_post(local, req.as_bytes(), 0.0);
        discrepancies[0] += usize::from(status != 200 || integrated != wanted);
        discrepancies[1] += usize::from(isolated.status != 200 || isolated.body != wanted);
        actual.push_str(&format!(
            "{wire}\t{status}\t{integrated}\t{}\t{}\n",
            isolated.status, isolated.body
        ));
        assert_eq!(server.active_snapshot_readers(), 0);
    };
    for &(owner, expected) in &requests {
        check(&mut live, owner, expected);
    }
    let (owner, key, expected) = single.unwrap();
    eng.write()
        .unwrap()
        .approve_builder_fee(owner, key, 0.0)
        .unwrap();
    assert!(
        eng.read()
            .unwrap()
            .approved_builders_for_user(&owner)
            .is_empty()
    );
    check(&mut model(), owner, "[]");
    eng.write()
        .unwrap()
        .approve_builder_fee(owner, key, 0.00042)
        .unwrap();
    check(&mut model(), owner, expected);
    let (owner, key, expected) = full.unwrap();
    assert!(
        eng.write()
            .unwrap()
            .approve_builder_fee(owner, [0x55; 20], 0.00001)
            .is_err()
    );
    eng.write()
        .unwrap()
        .approve_builder_fee(owner, key, 0.00032)
        .unwrap();
    check(&mut model(), owner, expected);
    for bad in [
        r#"{"type":"approvedBuilders"}"#,
        r#"{"type":"approvedBuilders","user":"0x00"}"#,
        r#"{"type":"approvedBuilders","user":"0x111111111111111111111111111111111111111G"}"#,
        r#"{"type":"approvedBuilders","nested":{"user":"0x1111111111111111111111111111111111111111"}}"#,
        r#"{"type":"approvedBuilders","user":null}"#,
    ] {
        let (status, _, body) = handle_info_request(bad.as_bytes(), local, &eng);
        let isolated = live.handle_post(local, bad.as_bytes(), 0.0);
        discrepancies[2] += usize::from(status != 422);
        discrepancies[3] += usize::from(isolated.status != 422);
        actual.push_str(&format!(
            "invalid\t{status}\t{body}\t{}\t{}\n",
            isolated.status, isolated.body
        ));
        assert_eq!(live.active_snapshot_readers(), 0);
    }
    std::fs::write(out.join("approvals.tsv"), actual).unwrap();
    println!(
        "owners=21 entries=100 valid=24 invalid=5 mismatches [valid integrated, model, invalid integrated, model]={discrepancies:?}"
    );
    assert_eq!(discrepancies, [0; 4]);
}
