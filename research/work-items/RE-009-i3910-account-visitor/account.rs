use revm_bytecode::primitives::{B256, KECCAK_EMPTY, U256};
use serde::Deserialize;
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct DbAccountInfo {
    #[serde(rename = "b", alias = "balance", default)]
    pub balance: U256,
    #[serde(rename = "n", alias = "nonce", default)]
    pub nonce: u64,
    #[serde(rename = "c", alias = "code_hash", default = "empty_code")]
    pub code_hash: B256,
}

fn empty_code() -> B256 {
    KECCAK_EMPTY
}

#[inline(never)]
pub fn read_account(input: &[u8]) -> Result<DbAccountInfo, rmp_serde::decode::Error> {
    let mut d = rmp_serde::Deserializer::from_read_ref(input);
    d.set_max_depth(32);
    DbAccountInfo::deserialize(&mut d)
}
#[inline(never)]
pub fn skip_sequence(input: &[u8]) -> Result<serde::de::IgnoredAny, rmp_serde::decode::Error> {
    let mut decoder = rmp_serde::Deserializer::from_read_ref(input);
    serde::Deserializer::deserialize_seq(&mut decoder, serde::de::IgnoredAny)
}
