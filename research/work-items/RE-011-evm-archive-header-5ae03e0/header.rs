// MIT. JSON-only Header field probe. The borrowed Data type models the Bytes layout.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    pub parent_hash: Hex<32>,
    #[serde(rename = "sha3Uncles")]
    pub ommers_hash: Hex<32>,
    #[serde(rename = "miner")]
    pub beneficiary: H160,
    pub state_root: Hex<32>,
    pub transactions_root: Hex<32>,
    pub receipts_root: Hex<32>,
    pub logs_bloom: Hex<256>,
    pub difficulty: U256,
    #[serde(with = "quantity")]
    pub number: u64,
    #[serde(with = "quantity")]
    pub gas_limit: u64,
    #[serde(with = "quantity")]
    pub gas_used: u64,
    #[serde(with = "quantity")]
    pub timestamp: u64,
    pub extra_data: Data,
    pub mix_hash: Hex<32>,
    pub nonce: Hex<8>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    pub base_fee_per_gas: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withdrawals_root: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    pub blob_gas_used: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    pub excess_blob_gas: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_beacon_block_root: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requests_hash: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_access_list_hash: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    pub slot_number: Option<u64>,
}

pub struct Hex<const N: usize>([u8; N]);
impl<const N: usize> Serialize for Hex<N> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write;
        let mut t = String::from("0x");
        for b in &self.0 {
            write!(t, "{:02x}", b).unwrap();
        }
        s.serialize_str(&t)
    }
}
mod quantity {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("0x{:x}", v))
    }
}
mod optional {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        if let Some(value) = v {
            super::quantity::serialize(value, s)
        } else {
            s.serialize_none()
        }
    }
}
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
