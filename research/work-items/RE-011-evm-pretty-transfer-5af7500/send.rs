// MIT. Field layout model for the two SendToEvmData bodies.
#[derive(Serialize)]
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
        let mut buf = const_hex::Buffer::<32, true>::new();
        s.serialize_str(buf.format(&self.0))
    }
}

#[derive(Serialize)]
pub struct Chain(pub u32);
#[derive(Serialize)]
pub struct Nonce(pub u64);

// A nonzero first word leaves zero available as the absent option.
// A borrowed slice models the pointer and length. No ownership claim.
#[repr(C)]
pub struct Data(pub std::num::NonZeroUsize, pub &'static [u8], pub std::cell::Cell<usize>);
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

#[test]
fn layout_and_fields() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<SendToEvmData>(), 88);
    assert_eq!(size_of::<Option<SendToEvmData>>(), 88);
    assert_eq!(offset_of!(Data, 1), 8);
    assert_eq!(serde_json::to_string_pretty(&Option::<SendToEvmData>::None).unwrap(), "null");
    assert_eq!(offset_of!(SendToEvmData, destination_recipient), 32);
    assert_eq!(offset_of!(SendToEvmData, destination_chain_id), 80);
    assert_eq!(offset_of!(SendToEvmData, gas_limit), 64);
    assert_eq!(offset_of!(SendToEvmData, nonce), 72);
    assert_eq!(offset_of!(SendToEvmData, data), 0);
    let send = SendToEvmData {
        destination_recipient: Recipient([0xff; 32]),
        destination_chain_id: Chain(u32::MAX),
        gas_limit: u64::MAX,
        nonce: Nonce(0),
        data: Data(std::num::NonZeroUsize::MIN, &[], std::cell::Cell::new(0)),
    };
    assert_eq!(serde_json::to_string_pretty(&Data(std::num::NonZeroUsize::MIN,
        &[0, 15, 255], std::cell::Cell::new(0))).unwrap(), "\"0x000fff\"");
    let output = serde_json::to_string_pretty(&send).unwrap();
    let keys: Vec<_> = output.lines().filter_map(|line| line.split('"').nth(1)).collect();
    assert_eq!(keys, ["destination_recipient", "destination_chain_id", "gas_limit", "nonce", "data"]);
    assert!(output.contains(&format!("0x{}", "ff".repeat(32))));
    assert!(output.contains("4294967295"));
    assert!(output.contains("18446744073709551615"));
}
