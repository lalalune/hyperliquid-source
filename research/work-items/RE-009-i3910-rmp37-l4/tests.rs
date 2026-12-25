fn snapshot_input(request: &str) -> Result<FileSnapshot, Rejection> {
    let json = format!(
        r#"{{"type":"fileSnapshot","request":{request},"outPath":"p","includeHeightInOutput":true}}"#
    );
    let InfoRequest::FileSnapshot { request, .. } = read(Some("application/json"), json.as_bytes())? else {
        panic!("unexpected Info request")
    };
    Ok(request)
}

#[test]
fn snapshot_sequence_defaults() {
    for (request, coin, details) in [
        (r#"["l4Snapshots",true,false]"#, None, false),
        (r#"["l4Snapshots",true,false,null]"#, None, false),
        (r#"["l4Snapshots",true,false,"BTC"]"#, Some("BTC"), false),
        (r#"["l4Snapshots",true,false,null,true]"#, None, true),
        (r#"["l4Snapshots",true,false,"BTC",true]"#, Some("BTC"), true),
    ] {
        let result = snapshot_input(request);
        println!("{request} => {result:?}");
        assert_eq!(
            result,
            Ok(FileSnapshot::L4Snapshots {
                include_users: true,
                include_trigger_orders: false,
                coin: coin.map(String::from),
                include_l4_details: details,
            })
        );
    }
}

#[test]
fn snapshot_map_defaults() {
    for (extra, coin, details) in [
        ("", None, false),
        (r#","coin":null"#, None, false),
        (r#","coin":"BTC""#, Some("BTC"), false),
        (r#","includeL4Details":true"#, None, true),
        (r#","coin":"BTC","includeL4Details":true"#, Some("BTC"), true),
    ] {
        let request = format!(
            r#"{{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":false{extra}}}"#
        );
        let result = snapshot_input(&request);
        println!("{request} => {result:?}");
        assert_eq!(
            result,
            Ok(FileSnapshot::L4Snapshots {
                include_users: true,
                include_trigger_orders: false,
                coin: coin.map(String::from),
                include_l4_details: details,
            })
        );
    }
}

#[test]
fn snapshot_sequence_lengths() {
    for (body, consumed) in [(r#"["l4Snapshots"]"#, 0), (r#"["l4Snapshots",true]"#, 1)] {
        let err = serde_json::from_str::<FileSnapshot>(body).unwrap_err();
        println!("{body} => {err}");
        let expected = format!(
            "invalid length {consumed}, expected struct variant FileSnapshotRequest::L4Snapshots with 4 elements"
        );
        assert_eq!(err.to_string(), expected);
    }
    let excess = r#"["l4Snapshots",true,false,null,true,false]"#;
    let err = serde_json::from_str::<FileSnapshot>(excess).unwrap_err();
    println!("{excess} => {err}");
    assert_eq!(err.to_string(), "invalid length 5, expected 4 elements in sequence");
}

#[test]
fn snapshot_rejected_inputs() {
    for request in [
        r#"{}"#,
        r#"{"includeUsers":true,"includeTriggerOrders":false}"#,
        r#"{"type":"l4Snapshots","includeTriggerOrders":false}"#,
        r#"{"type":"l4Snapshots","includeUsers":true}"#,
        r#"{"type":"l4Snapshots","includeUsers":true,"includeUsers":false,"includeTriggerOrders":false}"#,
        r#"{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":false,"coin":42}"#,
        r#"{"type":"l4Snapshots","includeUsers":true,"includeTriggerOrders":false,"includeL4Details":null}"#,
        r#"["unknown",true,false]"#,
        r#"["l4Snapshots"]"#,
        r#"["l4Snapshots",true]"#,
        r#"["l4Snapshots",null,false]"#,
        r#"["l4Snapshots",true,"no"]"#,
        r#"["l4Snapshots",true,false,true]"#,
        r#"["l4Snapshots",true,false,42]"#,
        r#"["l4Snapshots",true,false,null,null]"#,
        r#"["l4Snapshots",true,false,null,true,false]"#,
    ] {
        assert_eq!(snapshot_input(request), Err(Rejection::Data), "{request}");
    }
}
