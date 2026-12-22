// MIT. Specialized SendToEvmData writer for an in-memory JSON sink.
use serde::Serialize;
use std::hint::black_box;

pub struct Chain(pub u32);

impl Serialize for Chain {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Chain", &self.0)
    }
}

// Layout model adapted from RE-011-evm-pretty-transfer-5af7500/send.rs.
pub struct SendToEvmData {
    pub destination_recipient: Recipient,
    pub destination_chain_id: Chain,
    pub gas_limit: u64,
    pub nonce: Nonce,
    pub data: Data,
}

pub struct Recipient(pub [u8; 32]);
impl Serialize for Recipient {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(std::hint::black_box(&format!(
            "0x{:032x}{:032x}",
            u128::from_be_bytes(self.0[..16].try_into().unwrap()),
            u128::from_be_bytes(self.0[16..].try_into().unwrap())
        )))
    }
}
#[derive(Serialize)]
pub struct Nonce(pub u64);
#[repr(C)]
pub struct Data(
    pub std::num::NonZeroUsize,
    pub &'static [u8],
    pub std::cell::Cell<usize>,
);
impl Serialize for Data {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Ok(prefixed(self.1, s))
    }
}

// Only used for the infallible in-memory pretty JSON writer.
#[inline(never)]
fn prefixed<S: serde::Serializer>(bytes: &[u8], s: S) -> S::Ok {
    use std::fmt::Write;
    let mut hex = String::from("0x");
    for byte in bytes {
        write!(hex, "{byte:02x}").unwrap();
    }
    s.serialize_str(&hex).unwrap()
}

#[derive(Serialize)]
struct Wrap {
    chain: Chain,
    gas: u64,
    data: Data,
    items: Vec<SendToEvmData>,
    more: Option<SendToEvmData>,
}
fn main() {
    use serde::ser::SerializeMap;
    type Map<'a> =
        serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    black_box(gas::<Map> as fn(_, _, _) -> _);
    black_box(data::<Map> as fn(_, _, _) -> _);
    black_box(Map::serialize_entry::<str, u64> as fn(_, _, _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    black_box(Map::serialize_entry::<str, Data> as fn(_, _, _) -> _);
    let w = black_box(Wrap {
        chain: Chain(0),
        gas: 3,
        data: Data(std::num::NonZeroUsize::MIN, &[], std::cell::Cell::new(0)),
        items: vec![],
        more: None,
    });
    let mut out = Vec::new();
    let mut ser = serde_json::Serializer::pretty(&mut out);
    black_box(w.serialize(&mut ser)).unwrap();
    black_box(w.chain.serialize(&mut ser)).unwrap();
    black_box(out);
}
use serde::ser::SerializeStruct;
#[inline(never)]
fn gas<M: SerializeStruct>(m: &mut M, key: &'static str, v: &u64) -> Result<(), M::Error> {
    m.serialize_field(key, v)
}
#[inline(never)]
fn data<M: SerializeStruct>(m: &mut M, key: &'static str, v: &Data) -> Result<(), M::Error> {
    m.serialize_field(key, v)
}
impl Serialize for SendToEvmData {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_struct("SendToEvmData", 5)?;
        m.serialize_field("destination_recipient", &self.destination_recipient)?;
        m.serialize_field("destination_chain_id", &self.destination_chain_id)?;
        gas(&mut m, "gas_limit", &self.gas_limit)?;
        m.serialize_field("nonce", &self.nonce)?;
        data(&mut m, "data", &self.data)?;
        m.end()
    }
}

#[test]
fn field_layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<SendToEvmData>(), 88);
    assert_eq!(size_of::<Option<SendToEvmData>>(), 88);
    assert_eq!(offset_of!(SendToEvmData, data), 0);
    assert_eq!(offset_of!(SendToEvmData, destination_recipient), 32);
    assert_eq!(offset_of!(SendToEvmData, gas_limit), 64);
    assert_eq!(offset_of!(SendToEvmData, nonce), 72);
    assert_eq!(offset_of!(SendToEvmData, destination_chain_id), 80);
}

#[test]
fn pretty_bytes() {
    for (id, gas_limit, nonce, payload, hex) in [
        (0, u64::MAX, 0, &[][..], ""),
        (9999, 10, 9999, &[0, 15, 16, 255][..], "000f10ff"),
        (10000, 0, 10000, &[127][..], "7f"),
        (u32::MAX, 100, u64::MAX, &[255][..], "ff"),
    ] {
        let v = SendToEvmData {
            destination_recipient: Recipient(std::array::from_fn(|i| i as u8)),
            destination_chain_id: Chain(id),
            gas_limit,
            nonce: Nonce(nonce),
            data: Data(
                std::num::NonZeroUsize::MIN,
                payload,
                std::cell::Cell::new(0),
            ),
        };
        let expected = format!(
            r#"{{
  "destination_recipient": "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  "destination_chain_id": {id},
  "gas_limit": {gas_limit},
  "nonce": {nonce},
  "data": "0x{hex}"
}}"#
        );
        for room in 0..=expected.len() {
            let mut out = Vec::with_capacity(room);
            v.serialize(&mut serde_json::Serializer::pretty(&mut out))
                .unwrap();
            assert_eq!(out, expected.as_bytes());
        }
    }
}

#[test]
fn optional_value() {
    #[derive(Serialize)]
    struct Entry {
        send_to_evm_data: Option<SendToEvmData>,
    }
    let mut out = Vec::new();
    let none = Entry {
        send_to_evm_data: None,
    };
    none.serialize(&mut serde_json::Serializer::pretty(&mut out))
        .unwrap();
    assert_eq!(out, b"{\n  \"send_to_evm_data\": null\n}");
    out.clear();
    let some = Entry {
        send_to_evm_data: Some(SendToEvmData {
            destination_recipient: Recipient([0xff; 32]),
            destination_chain_id: Chain(17),
            gas_limit: 3,
            nonce: Nonce(19),
            data: Data(
                std::num::NonZeroUsize::MIN,
                &[0x42],
                std::cell::Cell::new(0),
            ),
        }),
    };
    some.serialize(&mut serde_json::Serializer::pretty(&mut out))
        .unwrap();
    assert_eq!(out, format!("{{\n  \"send_to_evm_data\": {{\n    \"destination_recipient\": \"0x{}\",\n    \"destination_chain_id\": 17,\n    \"gas_limit\": 3,\n    \"nonce\": 19,\n    \"data\": \"0x42\"\n  }}\n}}", "ff".repeat(32)).as_bytes());
}
