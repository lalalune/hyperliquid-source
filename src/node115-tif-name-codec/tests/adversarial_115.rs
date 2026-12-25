use node115_tif_name_codec::{Tif, SERIALIZE_OK_WORD};

#[test]
fn all_five_variants_round_trip_with_exact_tags_and_words() {
    let all = [
        (Tif::Alo, 0u8, "Alo"),
        (Tif::Ioc, 1u8, "Ioc"),
        (Tif::Gtc, 2u8, "Gtc"),
        (Tif::FrontendMarket, 3u8, "FrontendMarket"),
        (Tif::LiquidationMarket, 4u8, "LiquidationMarket"),
    ];
    for (tif, tag, name) in all {
        assert_eq!(tif.tag(), tag);
        assert_eq!(tif.as_str(), name);
        assert_eq!(tif.tagged_result_word(), 0x09 | ((tag as u64) << 8));
        assert_eq!(Tif::from_name(name), Ok(tif));
        assert_eq!(Tif::from_bytes(name.as_bytes()), Ok(tif));
    }
}

#[test]
fn near_miss_case_whitespace_and_nul_names_rejected() {
    for bad in [
        "",
        "alo",
        "ALO",
        "Alo ",
        " Alo",
        "Alo\0",
        "IOC",
        "GTC",
        "Frontend",
        "FrontendMarket2",
        "LiquidationMarket\n",
    ] {
        let err = Tif::from_name(bad).unwrap_err();
        assert_eq!(err.value(), bad);
        assert_eq!(Tif::from_bytes(bad.as_bytes()).unwrap_err().value(), bad);
    }
}

#[test]
fn invalid_utf8_bytes_take_lossy_unknown_path() {
    let err = Tif::from_bytes(b"Alo\xff").unwrap_err();
    assert_eq!(err.value(), "Alo\u{fffd}");
    let err2 = Tif::from_bytes(&[0x80, 0x81, 0xfe, 0xff]).unwrap_err();
    assert!(err2.value().contains('\u{fffd}'));
}

#[test]
fn msgpack_fixstr_appends_without_clobbering_prefix() {
    assert_eq!(SERIALIZE_OK_WORD, 0x8000_0000_0000_0004);
    let mut out = vec![0xde, 0xad];
    for tif in [
        Tif::Alo,
        Tif::Ioc,
        Tif::Gtc,
        Tif::FrontendMarket,
        Tif::LiquidationMarket,
    ] {
        let start = out.len();
        assert_eq!(tif.write_msgpack(&mut out), SERIALIZE_OK_WORD);
        let name = tif.as_str().as_bytes();
        assert_eq!(out[start], 0xa0 | (name.len() as u8));
        assert_eq!(&out[start + 1..], name);
    }
    assert_eq!(&out[..2], &[0xde, 0xad]);
}

#[test]
fn optional_field_keeps_the_slot_at_the_last_tag_and_nil_boundary() {
    for (value, bytes) in [
        (Some(Tif::LiquidationMarket), &b"\xb1LiquidationMarket"[..]),
        (None, &b"\xc0"[..]),
    ] {
        for named in [false, true] {
            let mut out = vec![0xff];
            let word = Tif::write_optional_field(value, named, &mut out);
            assert_eq!(word, 0x8000_0000_0000_0004);
            let prefix: &[u8] = if named { b"\xff\xa3tif" } else { b"\xff" };
            assert_eq!(out, [prefix, bytes].concat());
        }
    }
}
