use node115_spot_mark_codec::{PriceErrorDuration, PriceKey, SpotMarkKind};

#[test]
fn named_entry_preserves_float_payload_and_null_position() {
    let mut bytes = vec![0xff];
    PriceErrorDuration {
        err_duration: f64::from_bits(0x7ff8_0001_0203_0405),
        first_err_time: None,
        last_err_time: Some("2000-01-01T00:00:00"),
    }
    .append_entry(&mut bytes, PriceKey::Pair(128, SpotMarkKind::Mark), true)
    .unwrap();
    assert_eq!(bytes, b"\xff\x92\x81\xa1p\x92\xcc\x80\xa4Mark\x83\xacerr_duration\xcb\x7f\xf8\0\x01\x02\x03\x04\x05\xaefirst_err_time\xc0\xadlast_err_time\xb32000-01-01T00:00:00");
}

#[test]
fn compact_entry_uses_byte_lengths_and_retains_negative_zero() {
    // Synthetic text stresses the downstream writer independently of calendar formatting.
    for (size, header) in [
        (31, &[0xbf][..]),
        (32, &[0xd9, 32]),
        (255, &[0xd9, 255]),
        (256, &[0xda, 1, 0]),
        (65535, &[0xda, 255, 255]),
        (65536, &[0xdb, 0, 1, 0, 0]),
    ] {
        let text = "é".to_owned() + &"x".repeat(size - 2);
        let mut bytes = Vec::new();
        PriceErrorDuration {
            err_duration: -0.0,
            first_err_time: Some(&text),
            last_err_time: None,
        }
        .append_entry(&mut bytes, PriceKey::NativePx, false)
        .unwrap();
        let prefix = b"\x92\x81\xa1s\xa8nativePx\x93\xcb\x80\0\0\0\0\0\0\0";
        assert_eq!(
            bytes,
            [prefix.as_slice(), header, text.as_bytes(), &[0xc0]].concat()
        );
    }
}
