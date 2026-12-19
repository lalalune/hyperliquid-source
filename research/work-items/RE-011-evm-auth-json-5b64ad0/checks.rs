#[test]
fn authorization_record_fields() {
    use std::mem::{offset_of, size_of};
    type Item = SignedAuthorizationWire;
    assert_eq!(size_of::<Item>(), 128);
    assert_eq!(offset_of!(Item, chain_id), 0);
    assert_eq!(offset_of!(Item, r), 32);
    assert_eq!(offset_of!(Item, s), 64);
    assert_eq!(offset_of!(Item, nonce), 96);
    assert_eq!(offset_of!(Item, address), 104);
    assert_eq!(offset_of!(Item, y_parity), 124);
    let mut items = vec![];
    for n in [0, 1, 9, 10, 99, 100, 255] {
        let item = Item {
            chain_id: U256([0; 4]),
            address: H160([0; 20]),
            nonce: u64::MAX,
            y_parity: n,
            r: U256([1, 0, 0, 0]),
            s: U256([2, 0, 0, 0]),
        };
        let text = format!(
            r#"{{"chainId":"0x0","address":"0x0000000000000000000000000000000000000000","nonce":"0xffffffffffffffff","yParity":{n},"r":"0x1","s":"0x2"}}"#
        );
        assert_eq!(serde_json::to_string(&item).unwrap(), text);
        items.push(item);
    }
    for count in [0, 1, items.len()] {
        let list = &items[..count];
        let compact = serde_json::to_string(list).unwrap();
        let pretty = serde_json::to_string_pretty(list).unwrap();
        assert_eq!(pretty.split_whitespace().collect::<String>(), compact);
        assert_eq!(compact.matches("\"yParity\"").count(), count);
    }
}
