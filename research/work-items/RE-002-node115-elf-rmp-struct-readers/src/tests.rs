//! Reads synthetic MessagePack. Structs may be maps or lists.
use serde::de::DeserializeOwned;
use types::list::*;

fn read<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    rmp_serde::from_slice(bytes).map_err(|e| e.to_string())
}

#[test]
fn map_and_list() {
    // {"r": 7, "o": 300}
    let v: at_1ea7390::PriorityKey = read(&[0x82, 0xa1, b'r', 7, 0xa1, b'o', 0xcd, 1, 44]).unwrap();
    assert_eq!((v.r.0, v.o.0), (7, 300));
    let v: at_1ea7390::PriorityKey = read(&[0x92, 7, 0xcd, 1, 44]).unwrap();
    assert_eq!((v.r.0, v.o.0), (7, 300));
}

#[test]
fn defaults_and_unknown_fields() {
    let v: at_1e51aa0::LiquidationCounters = read(&[0x80]).unwrap();
    assert_eq!((v.t, v.s, v.c, v.u, v.l), (0, 0, 0, 0, 0));
    // {"z": [1, nil], "l": 5}
    let v: at_1e51aa0::LiquidationCounters = read(&[0x82, 0xa1, b'z', 0x92, 1, 0xc0, 0xa1, b'l', 5]).unwrap();
    assert_eq!((v.t, v.l), (0, 5));
}

#[test]
fn time_of_both_depths() {
    let text = b"2026-01-02T03:04:05.5";
    let mut bytes = vec![0x81, 0xa1, b't', 0xa0 | text.len() as u8];
    bytes.extend(text);
    let one: at_1f5a4b0::ScheduledCancel = read(&bytes).unwrap();
    let two: at_1f569e0::ReferralState = read(&bytes).unwrap();
    assert_eq!(one.t.unwrap().0, two.t.0 .0);
    assert_eq!(two.t.0 .0.to_string(), "2026-01-02 03:04:05.500");
    bytes[6] = b'x';
    assert!(read::<at_1f569e0::ReferralState>(&bytes).is_err());
}

#[test]
fn errors() {
    let error = |bytes: &[u8]| read::<at_1ea7390::PriorityKey>(bytes).err().unwrap();
    assert_eq!(error(&[0x81, 0xa1, b'r', 7]), "missing field `o`");
    assert_eq!(error(&[0x82, 0xa1, b'r', 7, 0xa1, b'r', 7]), "duplicate field `r`");
    assert_eq!(error(&[0x91, 7]), "invalid length 1, expected struct PriorityKey with 2 elements");
    assert!(error(&[0x93, 7, 7, 7]).contains("array had incorrect length"));
    assert_eq!(error(&[0x82, 0xa1, b'r', 0xa1, b'r']), "wrong msgpack marker FixStr(1)");
}
