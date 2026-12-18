//! Log deserialization layout adapted from alloy-primitives 1.7.3 (MIT OR Apache-2.0), src/log/serde.rs.
//! Force inlining for this probe only. The original inlining settings are unknown.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
#[serde(from = "Vec<u8>")]
struct Payload(bytes::Bytes);
impl From<Vec<u8>> for Payload {
    fn from(b: Vec<u8>) -> Self {
        Self(b.into())
    }
}
#[derive(Deserialize)]
struct LogData {
    topics: Vec<[u8; 32]>,
    data: Payload,
}
struct Log<T = LogData> {
    address: [u8; 20],
    data: T,
}

#[derive(Deserialize)]
#[serde(rename = "Log")]
struct LogFlattenDeserializer<T> {
    address: [u8; 20],
    #[serde(flatten)]
    data: T,
}

#[derive(Deserialize)]
#[serde(rename = "Log")]
struct LogUnflattenDeserializer<T> {
    address: [u8; 20],
    data: T,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Log<T> {
    #[inline(always)]
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let LogFlattenDeserializer { address, data } = Deserialize::deserialize(deserializer)?;
            Ok(Self { address, data })
        } else {
            let LogUnflattenDeserializer { address, data } =
                Deserialize::deserialize(deserializer)?;
            Ok(Self { address, data })
        }
    }
}

#[derive(Deserialize)]
struct ReceiptWire {
    tx_type: u8,
    success: bool,
    cumulative_gas_used: u64,
    logs: Vec<Log>,
}
const _: () = assert!(size_of::<Log>() == 80 && size_of::<ReceiptWire>() == 40);
pub fn exercise(bytes: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Vec<ReceiptWire>>(bytes)));
}
