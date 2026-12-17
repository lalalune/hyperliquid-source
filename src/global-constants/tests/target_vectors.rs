use std::str::FromStr;

use global_constants::{
    parse_static_config_json, AwsName, ChainDisplay, ChainName, ParseError, SpotMarkKind,
    StaticConfigParseError,
};

#[test]
fn raw_name_bytes_have_no_trim_or_lossy_aliases() {
    for name in AwsName::ALL {
        let bytes = name.as_str().as_bytes();
        assert_eq!(AwsName::classify_bytes(bytes), name.discriminant());
        for suffix in [0, b' ', 0xff] {
            let mut malformed = bytes.to_vec();
            malformed.push(suffix);
            assert_eq!(AwsName::classify_bytes(&malformed), AwsName::UNKNOWN_SENTINEL);
        }
    }
    for bad in [b"".as_slice(), b"\xffEc", b"\xc0\x80", b"ec", b" Ec"] {
        assert_eq!(AwsName::classify_bytes(bad), AwsName::UNKNOWN_SENTINEL);
    }
}

#[test]
fn aws_name_display_applies_formatter_padding_and_precision() {
    // All 79 branches of 0x1774e60 tail-call Formatter::pad via 0x64df720.
    for name in AwsName::ALL {
        let wire = name.as_str();
        assert_eq!(format!("{name:*>16}"), format!("{wire:*>16}"));
        assert_eq!(format!("{name:^12.3}"), format!("{wire:^12.3}"));
        assert_eq!(format!("{name:.0}"), "");
    }
}

#[test]
fn aws_name_all_79_variants_roundtrip_and_node115_shifts() {
    assert_eq!(AwsName::COUNT, 79);
    assert_eq!(AwsName::ALL.len(), 79);
    // Node #115 specific shifts vs retired #94:
    assert_eq!(AwsName::EaTx.discriminant(), 13);
    assert_eq!(AwsName::SoloSandbox.discriminant(), 32);
    assert_eq!(AwsName::NvTestnet.discriminant(), 33);
    assert_eq!(AwsName::NvTestnet2.discriminant(), 34);
    assert_eq!(AwsName::NvMainnet3.discriminant(), 37);
    assert_eq!(AwsName::DummyNv.discriminant(), 39);
    assert_eq!(AwsName::DEFAULT_FALLBACK, AwsName::NvTestnet);

    for (idx, &variant) in AwsName::ALL.iter().enumerate() {
        assert_eq!(variant.discriminant(), idx as u8);
        assert_eq!(AwsName::from_discriminant(idx as u8), Some(variant));
        let name = variant.as_str();
        assert_eq!(variant.to_string(), name);
        assert_eq!(AwsName::from_str(name), Ok(variant));
        assert_eq!(AwsName::classify_byte(name), idx as u8);
        // Case sensitivity and boundary rejections:
        assert_eq!(AwsName::from_str(&name.to_lowercase()), Err(ParseError::VariantNotFound));
        assert_eq!(AwsName::from_str(&format!("{name}x")), Err(ParseError::VariantNotFound));
        assert_eq!(AwsName::classify_byte(&format!(" {name}")), 79);
    }
    assert_eq!(AwsName::from_discriminant(79), None);
    assert_eq!(AwsName::from_discriminant(255), None);
    assert_eq!(format!("{:?}", ParseError::VariantNotFound), "VariantNotFound");
    assert_eq!(ParseError::VariantNotFound.to_string(), "Matching variant not found");
}

#[test]
fn config_selectors_cover_every_valid_name() {
    for (index, name) in AwsName::ALL.into_iter().enumerate() {
        let factor: f64 = match index {
            1 | 2 | 9..=13 | 15 | 16 | 18 | 20 | 22 | 25 | 26 | 35..=38 => 1.0,
            _ => 5.0,
        };
        assert_eq!(name.scheduled_factor().to_bits(), factor.to_bits());
        assert_eq!(name.scratch_name_pair(), (2, index != 62 && index != 63));
    }
}

#[test]
fn aws_name_unicode_trim_and_rodata_4671d0_table() {
    // Unicode White_Space points checked in constants-static-name-flow-115:
    assert_eq!(
        AwsName::from_trimmed_str("\u{00a0}\u{1680}\u{2003}NvMainnet3\u{3000}\r\n"),
        Ok(AwsName::NvMainnet3)
    );
    assert_eq!(AwsName::from_trimmed_str("   \u{2000}\u{3000} "), Err(ParseError::VariantNotFound));

    // Exact 18 variants with 1.0 in .rodata 0x4671d0, 61 others with 5.0:
    let ones: Vec<u8> = AwsName::ALL
        .iter()
        .copied()
        .filter(|v| v.rodata_4671d0_f64() == 1.0)
        .map(AwsName::discriminant)
        .collect();
    assert_eq!(
        ones,
        vec![1, 2, 9, 10, 11, 12, 13, 15, 16, 18, 20, 22, 25, 26, 35, 36, 37, 38]
    );
    assert_eq!(
        AwsName::ALL
            .iter()
            .filter(|v| v.rodata_4671d0_f64() == 5.0)
            .count(),
        61
    );

    // Exact 7 variants in 0x10078c000 bitmask:
    let masked: Vec<AwsName> = AwsName::ALL
        .iter()
        .copied()
        .filter(|v| v.is_solo_heavy_or_locker())
        .collect();
    assert_eq!(
        masked,
        vec![
            AwsName::HeavyTestnet,
            AwsName::HeavyMainnet,
            AwsName::SoloTestnet,
            AwsName::SoloMainnet,
            AwsName::LockerTestnet,
            AwsName::LockerMainnet,
            AwsName::SoloSandbox,
        ]
    );
}

#[test]
fn static_config_json_grammar_and_whitespace_mask() {
    let never = || -> AwsName { panic!("fallback should not run") };

    assert_eq!(
        parse_static_config_json(r#"{"aws_name":"SoloSandbox"}"#, never),
        Ok(AwsName::SoloSandbox)
    );
    // Externally tagged unit variant accepted by 0x1773070:
    assert_eq!(
        parse_static_config_json(r#"{"aws_name": {"EaTx": null}}"#, never),
        Ok(AwsName::EaTx)
    );
    // Sequence form accepted by 0x17771b0:
    assert_eq!(
        parse_static_config_json(r#" [ "NvMainnet2" ] "#, never),
        Ok(AwsName::NvMainnet2)
    );
    // Unknown fields ignored:
    assert_eq!(
        parse_static_config_json(
            r#"{"extra": [1, true, null, {"nested": "ok"}], "aws_name": "DummyNv", "num": -1.5e2}"#,
            never
        ),
        Ok(AwsName::DummyNv)
    );
    // Duplicate aws_name rejected:
    assert_eq!(
        parse_static_config_json(r#"{"aws_name":"Ec","aws_name":"Ea"}"#, never),
        Err(StaticConfigParseError::DuplicateField)
    );
    // Missing field invokes fallback:
    assert_eq!(
        parse_static_config_json(r#"{"other": 123}"#, || AwsName::JoinMainnet),
        Ok(AwsName::JoinMainnet)
    );
    assert_eq!(
        parse_static_config_json("[]", || AwsName::RpcMainnet2),
        Ok(AwsName::RpcMainnet2)
    );
    // Exact trailing whitespace mask 0x100002600 (9, 10, 13, 32 only):
    assert_eq!(
        parse_static_config_json("{\"aws_name\":\"Ec\"}\t\n\r ", never),
        Ok(AwsName::Ec)
    );
    for bad_ws in ["\x0b", "\x0c", "\u{00a0}", "x"] {
        let doc = format!("{{\"aws_name\":\"Ec\"}}{bad_ws}");
        assert_eq!(
            parse_static_config_json(&doc, never),
            Err(StaticConfigParseError::TrailingCharacters)
        );
    }
}

#[test]
fn missing_name_default_precedes_document_end_check() {
    for doc in ["{} garbage", "[] garbage", r#"{"other": 123} garbage"#] {
        let mut calls = 0;
        let result = parse_static_config_json(doc, || {
            calls += 1;
            AwsName::Ec
        });
        assert_eq!(calls, 1, "{doc}");
        assert_eq!(result, Err(StaticConfigParseError::TrailingCharacters));
        assert!(std::panic::catch_unwind(|| {
            parse_static_config_json(doc, || panic!("missing fallback file"))
        })
        .is_err());
    }
    for doc in ["{", "[", r#"{"other": }"#, r#"{"aws_name":"Ec"} garbage"#] {
        assert!(parse_static_config_json(doc, || panic!("unexpected fallback")).is_err());
    }
}

#[test]
fn joined_chain_and_spot_mark_codecs() {
    for c in ChainName::ALL {
        assert_eq!(ChainDisplay(c).to_string(), c.name());
        assert_eq!(ChainName::from_name(c.name()), Some(c));
    }
    for k in SpotMarkKind::ALL {
        assert_eq!(SpotMarkKind::from_name(k.name()), Some(k));
    }
}

#[test]
fn aws_name_is_scratch_matches_1568d80_predicate() {
    let mut scratch = Vec::new();
    for v in AwsName::ALL {
        if v.is_scratch() {
            scratch.push(v);
        }
    }
    assert_eq!(scratch, vec![AwsName::ScratchDummy, AwsName::ScratchCron]);
}
