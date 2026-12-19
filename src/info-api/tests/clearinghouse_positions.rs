use info_api::global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, PerpClearinghouseSummary};
use info_api::position::{project_position_values, RowInput};
use info_api::response::extended::{ActiveLeverage, AssetPositionSnapshot, MarginSummaryReply};

fn position(coin: &str, input: RowInput, decimals: u8) -> AssetPositionSnapshot {
    let values = project_position_values(input.size, input.mark, input.entry, decimals)
        .unwrap()
        .unwrap();
    let margin = input.values().unwrap().unwrap();
    AssetPositionSnapshot {
        coin: coin.into(),
        values,
        leverage: if input.isolated {
            ActiveLeverage::Isolated {
                value: input.leverage,
                raw_usd: format!("{:.1}", input.raw_usd as f64 / 1e6),
            }
        } else {
            ActiveLeverage::Cross {
                value: input.leverage,
            }
        },
        return_on_equity: margin.return_on_equity,
        liquidation_price: None,
        margin_used: margin.margin_used,
        max_leverage: 20,
        funding_all_time: -1.25,
        funding_since_open: 0.125,
        funding_since_change: -0.00000000004,
    }
}

fn short() -> AssetPositionSnapshot {
    position(
        "Z",
        RowInput {
            size: -30,
            mark: 1050,
            entry: 0,
            isolated: false,
            leverage: 3,
            raw_usd: 0,
        },
        3,
    )
}

fn server() -> InfoApiServer {
    let mut state = InfoStateSnapshot::new(ChainName::Mainnet, 12, 1700000000123);
    state.clearinghouse_states.insert(
        [0x11; 20],
        PerpClearinghouseSummary {
            margin_summary: MarginSummaryReply {
                account_value: "40.9685".into(),
                total_ntl_pos: "100.0315".into(),
                total_raw_usd: "-59.0".into(),
                total_margin_used: "40.0105".into(),
            },
            cross_margin_summary: MarginSummaryReply {
                account_value: "0.9685".into(),
                total_ntl_pos: "0.0315".into(),
                total_raw_usd: "1.0".into(),
                total_margin_used: "0.0105".into(),
            },
            cross_maintenance_margin_used: "0.00525".into(),
            withdrawable: "0.708".into(),
            time: 1700000000123,
        },
    );
    InfoApiServer::new(state)
}

fn query(server: &mut InfoApiServer, user: &str) -> String {
    let body = format!(
        r#"{{"type":"clearinghouseState","user":"0x{}"}}"#,
        user.repeat(20)
    );
    let result = server.handle_post("127.0.0.1".parse().unwrap(), body.as_bytes(), 0.001);
    assert_eq!(result.status, 200);
    result.body
}

#[test]
fn ordered_cross_and_isolated_rows_precede_time() {
    let mut server = server();
    let mut long = position(
        "A\"β",
        RowInput {
            size: 10,
            mark: 10_000_000,
            entry: 95_000_000,
            isolated: true,
            leverage: 2,
            raw_usd: -60_000_000,
        },
        0,
    );
    long.liquidation_price = Some(6.25);
    let mut flat = short();
    flat.values.signed_size = 0.0;
    server
        .snapshot
        .asset_positions
        .insert([0x11; 20], vec![short(), flat, long]);

    let body = query(&mut server, "11");
    let (_, positions) = body.split_once(r#""assetPositions":"#).unwrap();
    assert_eq!(
        positions,
        concat!(
            r#"[{"type":"oneWay","position":{"coin":"Z","szi":"-0.03","leverage":{"type":"cross","value":3},"#,
            r#""entryPx":null,"positionValue":"0.0315","unrealizedPnl":"0.0","returnOnEquity":"0.0","#,
            r#""liquidationPx":null,"marginUsed":"0.0105","maxLeverage":20,"#,
            r#""cumFunding":{"allTime":"-1.25","sinceOpen":"0.125","sinceChange":"0.0"}}},"#,
            r#"{"type":"oneWay","position":{"coin":"A\"β","szi":"10.0","leverage":{"type":"isolated","value":2,"rawUsd":"-60.0"},"#,
            r#""entryPx":"9.5","positionValue":"100.0","unrealizedPnl":"5.0","returnOnEquity":"0.1052631579","#,
            r#""liquidationPx":"6.25","marginUsed":"40.0","maxLeverage":20,"#,
            r#""cumFunding":{"allTime":"-1.25","sinceOpen":"0.125","sinceChange":"0.0"}}}],"time":1700000000123}"#,
        )
    );
}

#[test]
fn absent_user_empty_vector_and_present_zero_prices() {
    let mut server = server();
    let empty = r#""assetPositions":[]"#;
    assert!(query(&mut server, "11").contains(empty));
    let mut row = short();
    row.values.entry_price = Some(0.0);
    row.liquidation_price = Some(-0.0);
    row.max_leverage = u8::MAX;
    server
        .snapshot
        .asset_positions
        .insert([0x11; 20], vec![row]);
    let body = query(&mut server, "11");
    assert!(body.contains(r#""entryPx":"0.0""#));
    assert!(body.contains(r#""liquidationPx":"0.0""#));
    assert!(body.contains(r#""maxLeverage":255,"#));
    let peer = server.snapshot.clearinghouse_states[&[0x11; 20]].clone();
    server
        .snapshot
        .clearinghouse_states
        .insert([0x22; 20], peer);
    server
        .snapshot
        .asset_positions
        .insert([0x22; 20], Vec::new());
    assert!(query(&mut server, "22").contains(empty));
    assert!(query(&mut server, "33").contains(empty));
    server.snapshot.clearinghouse_states.remove(&[0x11; 20]);
    assert!(query(&mut server, "11").contains(empty));
}
