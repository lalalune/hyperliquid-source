use node115_margin_mode_codec::MarginMode;

#[test]
fn serializer_tag_dispatch_maps_two_through_255_to_strict_isolated() {
    assert_eq!(MarginMode::from_serializer_tag(0), MarginMode::Normal);
    assert_eq!(MarginMode::from_serializer_tag(1), MarginMode::NoCross);
    for tag in 2u8..=u8::MAX {
        assert_eq!(
            MarginMode::from_serializer_tag(tag),
            MarginMode::StrictIsolated,
            "tag {tag}"
        );
    }
}

#[test]
fn exact_case_sensitive_name_matching_and_rejection() {
    for mode in MarginMode::ALL {
        assert_eq!(MarginMode::from_name(mode.name()), Some(mode));
        assert_eq!(mode.tagged_result_word(), 0x09 | ((mode.tag() as u64) << 8));
    }
    for bad in [
        "",
        "Normal",
        "no_cross",
        "nocross",
        "strict_isolated",
        "StrictIsolated",
        "normal ",
        "noCross\0",
    ] {
        assert_eq!(MarginMode::from_name(bad), None);
    }
}

#[test]
fn msgpack_fixstr_headers_and_prefix_preservation() {
    let mut buf = vec![0x01, 0x02];
    MarginMode::Normal.append_msgpack_fixstr(&mut buf);
    MarginMode::NoCross.append_msgpack_fixstr(&mut buf);
    MarginMode::StrictIsolated.append_msgpack_fixstr(&mut buf);
    assert_eq!(&buf[..2], &[0x01, 0x02]);
    assert_eq!(&buf[2..9], b"\xa6normal");
    assert_eq!(&buf[9..17], b"\xa7noCross");
    assert_eq!(&buf[17..32], b"\xaestrictIsolated");
}
