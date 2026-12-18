#[derive(Deserialize, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Ip(std::net::Ipv4Addr),
}
#[inline(never)]
pub fn read_key(reader: &mut crate::Reader) -> Result<Key, serde_json::Error> {
    Key::deserialize(reader)
}

#[no_mangle]
pub fn key_ok(reader: &mut crate::Reader) -> bool {
    std::hint::black_box(read_key(reader)).is_ok()
}

#[test]
fn priority_key() {
    let key: Key = serde_json::from_str(r#"{"Ip":"192.0.2.1"}"#).unwrap();
    assert!(key == Key::Ip(std::net::Ipv4Addr::new(192, 0, 2, 1)));
    for bad in [r#""192.0.2.1""#, r#"{"ip":"192.0.2.1"}"#, r#"{"Ip":"::1"}"#, r#""Ip""#] {
        assert!(serde_json::from_str::<Key>(bad).is_err());
    }
}
