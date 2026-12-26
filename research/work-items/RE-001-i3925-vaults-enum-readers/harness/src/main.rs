use serde::Deserialize;
use std::collections::BTreeSet;
#[derive(Debug, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum VaultRelationship {
    Normal,
    Child,
    Parent {
        #[serde(rename = "childAddresses")]
        child_addresses: BTreeSet<[u8; 20]>,
    },
}
#[derive(Debug, Deserialize)]
pub enum VaultSpotMode {
    D,
    U,
}
#[inline(never)]
pub fn relationship(b: &[u8]) -> Result<VaultRelationship, serde_json::Error> {
    serde_json::from_slice(b)
}
#[inline(never)]
pub fn mode(b: &[u8]) -> Result<Option<VaultSpotMode>, rmp_serde::decode::Error> {
    let mut reader = rmp_serde::Deserializer::from_read_ref(b);
    let read: fn(_) -> _ = std::hint::black_box(
        Option::<VaultSpotMode>::deserialize::<&mut rmp_serde::Deserializer<_>>,
    );
    read(&mut reader)
}
fn main() {
    let b = std::hint::black_box(&[1u8, 2][..]);
    let _ = std::hint::black_box((relationship(b), mode(b)));
}
