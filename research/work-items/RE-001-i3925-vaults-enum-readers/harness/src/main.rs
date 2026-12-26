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
    typed(b);
    let _ = std::hint::black_box((relationship(b), mode(b)));
}
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ParentVaultState {
    pub mptc: UsdcNtl,
    pub ptc: UsdcNtl,
}
fn typed(b: &[u8]) {
    let read: fn(_) -> _ =
        std::hint::black_box(VaultSpotMode::deserialize::<&mut serde_json::Deserializer<_>>);
    let _ = read(&mut serde_json::Deserializer::from_str(
        std::str::from_utf8(b).unwrap(),
    ));
    let write: fn(_, _) -> _ = std::hint::black_box(
        ParentVaultState::serialize::<&mut serde_json::Serializer<&mut Vec<u8>, _>>,
    );
    let mut out = Vec::new();
    let _ = write(
        &ParentVaultState {
            mptc: UsdcNtl(0),
            ptc: UsdcNtl(1),
        },
        &mut serde_json::Serializer::pretty(&mut out),
    );
    std::hint::black_box(out);
}

#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct UsdcNtl(pub u64);
