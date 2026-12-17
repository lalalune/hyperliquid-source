use fields::{Action, Address, Hash, Integer};
use serde::{Serializer, ser::SerializeMap};

#[test]
fn fixed_and_trimmed_words() {
    let mut buf = vec![];
    let mut s = serde_json::Serializer::new(&mut buf);
    let mut m = s.serialize_map(None).unwrap();
    fields::hash(&mut m, "tx_hash", &Hash([0; 32])).unwrap();
    fields::vault(&mut m, "vaultAddress", &Some(Address([15; 20]))).unwrap();
    fields::number(&mut m, "r", &Integer([1, 2, 3, 10])).unwrap();
    fields::number(&mut m, "s", &Integer([0; 4])).unwrap();
    m.end().unwrap();
    assert_eq!(
        String::from_utf8(buf).unwrap(),
        format!(
            r#"{{"tx_hash":"0x{}","vaultAddress":"0x{}","r":"0xa000000000000000300000000000000020000000000000001","s":"0x0"}}"#,
            "00".repeat(32),
            "0f".repeat(20)
        )
    );
}

#[test]
fn empty_and_multiple_actions() {
    assert_eq!(size_of::<Action>(), 360);
    let actions = [Action([1; 45]), Action([2; 45])];
    for i in 0..=2 {
        let mut buf = vec![];
        let mut s = serde_json::Serializer::new(&mut buf);
        let mut m = s.serialize_map(None).unwrap();
        fields::actions(&mut m, "signed_actions", &&actions[..i]).unwrap();
        fields::expiry(&mut m, "expiresAfter", &Some(u64::MAX)).unwrap();
        m.end().unwrap();
        let expected = serde_json::to_string(&actions[..i]).unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            format!(r#"{{"signed_actions":{expected},"expiresAfter":18446744073709551615}}"#)
        );
    }
}

#[test]
fn absent_values_at_the_map_boundary() {
    let mut buf = vec![];
    let mut s = serde_json::Serializer::new(&mut buf);
    let mut m = s.serialize_map(None).unwrap();
    fields::vault(&mut m, "vaultAddress", &None).unwrap();
    fields::expiry(&mut m, "expiresAfter", &None).unwrap();
    m.end().unwrap();
    assert_eq!(buf, br#"{"vaultAddress":null,"expiresAfter":null}"#);
}
