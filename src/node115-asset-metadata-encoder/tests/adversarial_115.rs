//! Node #115 boundary and adversarial tests for `node115-asset-metadata-encoder`
//! (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_asset_metadata_encoder::{
    AssetMetadata, GrowthMode, MarginMode, OutsideTimestampProfile, Timestamp, encode,
};

fn base_meta<'a>(name: &'a str) -> AssetMetadata<'a> {
    AssetMetadata {
        sz_decimals: 4,
        name,
        max_leverage: 50,
        margin_table_id: 1,
        only_isolated: false,
        is_delisted: false,
        margin_mode: MarginMode::Normal,
        growth_mode: GrowthMode::Disabled,
        last_fee_scale_change_time: None,
        deployer_fee_scale: None,
    }
}

#[test]
fn omits_defaults_and_escapes_control_and_quote_characters() {
    let m = base_meta("A\"B\\C\n\r\t\u{0008}\u{000c}\u{0001}\u{001f}");
    let json = encode(&m).expect("encode");
    assert_eq!(
        json,
        "{\"szDecimals\":4,\"name\":\"A\\\"B\\\\C\\n\\r\\t\\b\\f\\u0001\\u001f\",\"maxLeverage\":50,\"marginTableId\":1}"
    );
}

#[test]
fn formats_all_optional_modes_and_fee_scale_edge_values() {
    let mut m = base_meta("BTC");
    m.only_isolated = true;
    m.is_delisted = true;
    m.margin_mode = MarginMode::StrictIsolated;
    m.growth_mode = GrowthMode::Blocked;
    m.deployer_fee_scale = Some(-0.0);
    let json = encode(&m).expect("encode");
    assert!(json.contains("\"onlyIsolated\":true"));
    assert!(json.contains("\"isDelisted\":true"));
    assert!(json.contains("\"marginMode\":\"strictIsolated\""));
    assert!(json.contains("\"growthMode\":\"blocked\""));
    // Negative zero normalizes to "0.0".
    assert!(json.contains("\"deployerFeeScale\":\"0.0\""));

    let mut m2 = base_meta("ETH");
    m2.margin_mode = MarginMode::NoCross;
    m2.growth_mode = GrowthMode::Enabled;
    m2.deployer_fee_scale = Some(1.250000);
    let json2 = encode(&m2).expect("encode");
    assert!(json2.contains("\"marginMode\":\"noCross\""));
    assert!(json2.contains("\"growthMode\":\"enabled\""));
    assert!(json2.contains("\"deployerFeeScale\":\"1.25\""));
}

#[test]
fn rejects_niche_zero_packed_date_timestamp() {
    let mut m = base_meta("SOL");
    m.last_fee_scale_change_time = Some(Timestamp {
        packed_date: 0,
        seconds: 0,
        nanos: 0,
    });
    assert_eq!(encode(&m), Err(OutsideTimestampProfile));
}

#[test]
fn empty_tables_keep_universe_order_duplicates_and_full_token_width() {
    use node115_asset_metadata_encoder::encode_without_margin_tables;

    assert_eq!(
        encode_without_margin_tables(&[], 0).unwrap(),
        r#"{"universe":[],"collateralToken":0}"#
    );
    let a = base_meta("Z");
    let mut b = base_meta("A");
    b.growth_mode = GrowthMode::Enabled;
    let first = r#"{"szDecimals":4,"name":"Z","maxLeverage":50,"marginTableId":1}"#;
    let second =
        r#"{"szDecimals":4,"name":"A","maxLeverage":50,"marginTableId":1,"growthMode":"enabled"}"#;
    assert_eq!(
        encode_without_margin_tables(&[a, b, a], u64::MAX).unwrap(),
        format!(
            r#"{{"universe":[{first},{second},{first}],"collateralToken":18446744073709551615}}"#
        )
    );
    b.last_fee_scale_change_time = Some(Timestamp {
        packed_date: 0,
        seconds: 0,
        nanos: 0,
    });
    for assets in [[a, b], [b, a]] {
        assert_eq!(
            encode_without_margin_tables(&assets, 1),
            Err(OutsideTimestampProfile)
        );
    }
}
