use super::*;
use rmp_serde::config::BytesMode;
use serde::Serialize;

fn check(i: Option<(u64, bool)>, body: &[u8]) {
    let value = Optional { i };
    let name = [0x81, 0xa1, b'i'];
    let compact_value = [&[0x91][..], body].concat();
    assert_eq!(named::write(&value).unwrap(), [&name[..], body].concat());
    assert_eq!(compact::write(&value).unwrap(), compact_value);
    let mut forced = Vec::new();
    let mut writer = rmp_serde::Serializer::new(&mut forced).with_bytes(BytesMode::ForceAll);
    value.serialize(&mut writer).unwrap();
    assert_eq!(forced, compact_value);
}

#[test]
fn nil_and_boolean_tags() {
    check(None, &[0xc0]);
    check(Some((0, false)), &[0x92, 0, 0xc2]);
    check(Some((0, true)), &[0x92, 0, 0xc3]);
}

#[test]
fn unsigned_widths() {
    for (n, encoded) in [
        (127, &[127][..]),
        (128, &[0xcc, 128]),
        (255, &[0xcc, 255]),
        (256, &[0xcd, 1, 0]),
        (65535, &[0xcd, 255, 255]),
        (65536, &[0xce, 0, 1, 0, 0]),
        (0xffff_ffff, &[0xce, 255, 255, 255, 255]),
        (0x1_0000_0000, &[0xcf, 0, 0, 0, 1, 0, 0, 0, 0]),
        (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
    ] {
        check(Some((n, true)), &[&[0x92][..], encoded, &[0xc3]].concat());
    }
}

#[test]
fn short_writes_fail() {
    let value = Optional {
        i: Some((u64::MAX, false)),
    };
    for n in 0..12 {
        let mut buf = vec![0u8; n];
        let mut writer = rmp_serde::Serializer::new(&mut buf[..]);
        assert!(value.serialize(&mut writer).is_err());
    }
}
