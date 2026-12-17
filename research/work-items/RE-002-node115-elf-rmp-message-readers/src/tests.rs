//! Reads synthetic MessagePack into types without stand-ins.
use serde::de::DeserializeOwned;
use types::message::*;

fn read<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    rmp_serde::from_slice(bytes).map_err(|e| e.to_string())
}
fn text(s: &str) -> Vec<u8> {
    let mut out = vec![0xa0 | s.len() as u8];
    out.extend(s.as_bytes());
    out
}

#[test]
fn map_and_list() {
    // {"name": "a", "allowed": true}
    let map = [vec![0x82], text("name"), text("a"), text("allowed"), vec![0xc3]].concat();
    let v: at_18e1ea0::FirewallEntry = read(&map).unwrap();
    assert_eq!((v.allowed, v.name.as_str()), (true, "a"));
    let v: at_18e1ea0::FirewallEntry = read(&[0x92, 0xc3, 0xa1, b'a']).unwrap();
    assert_eq!((v.allowed, v.name.as_str()), (true, "a"));
}

#[test]
fn both_names_of_a_field() {
    for names in [["b", "t", "e", "i"], ["block_number", "tx_index", "event_type", "event_index"]] {
        let mut bytes = vec![0x85];
        for (i, name) in names.iter().enumerate() {
            bytes.extend(text(name));
            bytes.push(i as u8 + 1);
        }
        bytes.extend(text("h"));
        bytes.extend(text("0x"));
        let error = read::<at_1b18ec0::EthEventId>(&bytes).err().unwrap();
        // The four numbers are accepted, and the short hash is not.
        assert!(!error.contains("field"), "{error}");
        bytes[0] = 0x84;
        assert_eq!(read::<at_1b18ec0::EthEventId>(&bytes).err().unwrap(), "missing field `h`");
    }
}

#[test]
fn errors() {
    let error = |bytes: &[u8]| read::<at_1a17fb0::EvmTxLookup>(bytes).err().unwrap();
    assert_eq!(error(&[0x91, 7]), "invalid length 1, expected struct EvmTxLookup with 2 elements");
    let index = text("index");
    assert_eq!(error(&[vec![0x81], index.clone(), vec![7]].concat()), "missing field `blockNumber`");
    assert_eq!(error(&[vec![0x82], index.clone(), vec![7], index, vec![7]].concat()), "duplicate field `index`");
}
