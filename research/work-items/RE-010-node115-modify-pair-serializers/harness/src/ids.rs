//! Order ids on the wire.
use node115_alt_trading_action_serialize::hex::serialize_raw;
use serde::{Serialize, Serializer};

/// 16 bytes written as `0x` and 32 hexadecimal digits.
pub struct H128([u8; 16]);
impl Serialize for H128 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 2 + 2 * 16], &self.0, s)
    }
}

#[derive(Serialize)]
pub struct Cloid(H128);

/// Written as its content alone: the number, or the client id as text.
#[derive(Serialize)]
#[serde(untagged)]
pub enum OrderId {
    Oid(u64),
    Cloid(Cloid),
}

#[derive(Serialize)]
pub struct CancelByCloid {
    pub asset: u32,
    pub cloid: Cloid,
}
