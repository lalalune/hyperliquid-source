#![forbid(unsafe_code)]
use alloy_primitives::{Address, Bytes, FixedBytes};
use node115_archive_block::wire::{SystemTxWire, TransactionSignedWire};
use rmp_serde::{decode::Error, from_slice};
use serde::{Deserialize, de::value::U8Deserializer};

fn bin(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc4, u8::try_from(payload.len()).unwrap()];
    out.extend_from_slice(payload);
    out
}

fn sequence(len: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xdc, 0, len];
    out.extend_from_slice(payload);
    out
}

#[test]
fn fixed_length_and_optional_prefixes() {
    let twenty = [19; 20];
    let value = Address::from(twenty);
    assert_eq!(from_slice::<Option<Address>>(&[0xc0]).unwrap(), None);
    for data in [bin(&twenty), sequence(20, &twenty)] {
        assert_eq!(from_slice::<Address>(&data).unwrap(), value);
        assert_eq!(from_slice::<Option<Address>>(&data).unwrap(), Some(value));
        for k in 0..data.len() {
            assert!(from_slice::<Option<Address>>(&data[..k]).is_err(), "cut {k}");
        }
    }
    for n in [0u8, 1, 19, 21, 32] {
        let v = vec![19; n.into()];
        for data in [bin(&v), sequence(n, &v)] {
            assert!(from_slice::<Address>(&data).is_err());
            assert!(from_slice::<Option<Address>>(&data).is_err());
            assert_eq!(from_slice::<Bytes>(&data).unwrap().as_ref(), v);
        }
    }
}

#[test]
fn fixed_seq_conditional_trailing_probe() {
    // Alloy probes once after twenty successful u8s using if let Ok(Some(_)).
    let twenty = [19; 20];
    let mut data = sequence(21, &twenty);
    assert_eq!(from_slice::<Address>(&data).unwrap(), Address::from(twenty));
    data.push(0);
    assert!(from_slice::<Address>(&data).is_err());
    *data.last_mut().unwrap() = 0xc0;
    assert_eq!(from_slice::<Address>(&data).unwrap(), Address::from(twenty));
    assert!(from_slice::<Bytes>(&data).is_err());
    data[2] = 22;
    assert!(from_slice::<Address>(&data).is_err());
    let mut malformed = sequence(20, &twenty);
    *malformed.last_mut().unwrap() = 0xc0;
    assert!(from_slice::<Address>(&malformed).is_err());
}

#[test]
fn hex_and_non_string_routes() {
    let mut text = vec![0xd9,42];
    text.extend_from_slice(b"0x");
    text.extend_from_slice(&b"ab".repeat(20));
    assert_eq!(from_slice::<FixedBytes<20>>(&text).unwrap().0, [0xab;20]);
    assert_eq!(from_slice::<Bytes>(&text).unwrap().as_ref(), &[0xab;20]);
    *text.last_mut().unwrap() = b'!';
    assert!(from_slice::<FixedBytes<20>>(&text).is_err());
    let expected = "a variable number of bytes represented as a hex string";
    assert!(matches!(from_slice::<Bytes>(&text), Err(Error::Syntax(s)) if s.contains("a valid hex string")));
    for bad in [&[0x80][..], &[0x01], &[0xd4,1,2]] {
        assert!(matches!(from_slice::<Bytes>(bad), Err(Error::Syntax(s)) if s.contains(expected)));
        assert!(matches!(from_slice::<Address>(bad), Err(Error::Syntax(s)) if s.contains("20 bytes") && s.contains("length 40")));
    }
}

#[test]
fn both_concrete_visitor_errors_on_every_binary_byte() {
    for value in 0..=255 {
        let data = bin(&[value]);
        let direct = SystemTxWire::deserialize(U8Deserializer::<Error>::new(value)).unwrap_err();
        let system = from_slice::<Vec<SystemTxWire>>(&data).unwrap_err();
        let signed = from_slice::<Vec<TransactionSignedWire>>(&data).unwrap_err();
        assert_eq!(direct.to_string(), system.to_string());
        assert!(matches!(system, Error::Syntax(s)
            if s == format!("invalid type: integer \x60{value}\x60, expected struct SystemTxWire")));
        assert!(matches!(signed, Error::Syntax(s)
            if s == format!("invalid type: integer \x60{value}\x60, expected struct TransactionSignedWire")));
    }
    assert!(from_slice::<Vec<SystemTxWire>>(&bin(&[])).unwrap().is_empty());
    assert!(from_slice::<Vec<TransactionSignedWire>>(&bin(&[])).unwrap().is_empty());
}
