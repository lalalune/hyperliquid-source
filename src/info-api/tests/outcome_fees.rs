use info_api::response::extended::{OutcomeMetaSnapshot, OutcomeSideSpec, OutcomeSpecEntry};

#[test]
fn outcome_fee_presence_before_formatting() {
    assert_eq!(
        OutcomeMetaSnapshot::default().to_json(),
        r#"{"outcomes":[],"questions":[],"deployers":[]}"#
    );
    let mut snapshot = OutcomeMetaSnapshot {
        outcomes: vec![OutcomeSpecEntry {
            outcome: 1,
            name: String::new(),
            description: String::new(),
            side_specs: [
                OutcomeSideSpec { name: String::new() },
                OutcomeSideSpec { name: String::new() },
            ],
            quote_token: "USDC".into(),
            venue: None,
            deployer_fee_scale: 0.0,
        }],
        ..Default::default()
    };
    for (outer, inner, venue, outer_text, inner_text) in [
        (0.0, -0.0, None, None, Some("0.0")),
        (-0.0, 0.0, Some(""), Some("0.0"), None),
        (1e-12, -1e-12, Some("hl"), Some("0.0"), Some("0.0")),
        (1.23456789016, 0.5, None, Some("1.2345678902"), Some("0.5")),
        (0.0, 0.0, None, None, None),
    ] {
        snapshot.fee_scale = outer;
        snapshot.outcomes[0].deployer_fee_scale = inner;
        snapshot.outcomes[0].venue = venue.map(String::from);
        let json = snapshot.to_json();
        println!(
            "case {:016x} {:016x} {json}",
            outer.to_bits(),
            inner.to_bits()
        );
        for (key, text) in [
            ("feeScale", outer_text),
            ("deployerFeeScale", inner_text),
            ("venue", venue),
        ] {
            let prefix = format!(r#","{key}":"#);
            assert_eq!(json.contains(&prefix), text.is_some());
            if let Some(value) = text {
                assert!(json.contains(&format!(r#"{prefix}"{value}""#)));
            }
        }
        assert!(!json.contains(",}"));
    }
}
