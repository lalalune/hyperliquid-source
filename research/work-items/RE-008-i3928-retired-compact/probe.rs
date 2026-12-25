#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
type Writer<'a> = rmp_serde::Serializer<&'a mut Vec<u8>>;
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Hex(pub [u8; 20]);
impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0; 42];
        serializer.serialize_str(staking_hex::encode(&mut buf, &self.0, false))
    }
}
#[derive(Serialize)]
pub struct Address(pub Hex);
#[derive(Serialize)]
pub struct Round(pub u64);
#[derive(Serialize)]
pub struct RetiredSigner {
    pub validator: Address,
    pub last_epoch_round: Round,
}
pub fn retired(v: &RetiredSigner, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
