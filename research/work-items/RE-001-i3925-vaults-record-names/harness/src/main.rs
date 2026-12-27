#![allow(dead_code)]
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[derive(Deserialize)]
pub struct Ownership {
    #[serde(alias = "fraction")]
    f: f64,
    #[serde(alias = "basis")]
    b: Ntl,
}
#[derive(Deserialize)]
pub struct ParentVaultState {
    mptc: UsdcNtl,
    ptc: UsdcNtl,
}
#[derive(Deserialize)]
pub struct Ntl(u64);
#[derive(Deserialize)]
pub struct UsdcNtl(u64);

#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum VaultRelationship {
    Normal,
    Child,
    Parent {
        #[serde(rename = "childAddresses")]
        child_addresses: BTreeSet<[u8; 20]>,
    },
}

fn main() {
    // Keep a shared invalid_length entry with a dynamic Expected argument.
    std::hint::black_box(
        <rmp_serde::decode::Error as serde::de::Error>::invalid_length
            as fn(_, &dyn serde::de::Expected) -> _,
    );
    let b = std::hint::black_box(&[1u8, 2][..]);
    let _ = std::hint::black_box(rmp_serde::from_slice::<Ownership>(b));
    let _ = std::hint::black_box(rmp_serde::from_slice::<ParentVaultState>(b));
    let write: fn(_, _) -> _ = std::hint::black_box(
        VaultRelationship::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>>,
    );
    let mut out = Vec::new();
    let _ = write(
        &VaultRelationship::Normal,
        &mut serde_json::Serializer::new(&mut out),
    );
    std::hint::black_box(out);
}
