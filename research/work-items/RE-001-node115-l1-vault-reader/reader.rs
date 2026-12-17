use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum VaultRelationship {
    Normal,
    Child,
    Parent {
        #[serde(rename = "childAddresses")]
        child_addresses: BTreeSet<[u8; 20]>,
    },
}

pub fn decode(b: &[u8]) -> Result<VaultRelationship, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
