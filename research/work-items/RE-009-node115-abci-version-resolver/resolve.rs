//! RE-009 #3923, Linux #115. Compile-only with external signature predicates.
//! The row type carries only the stride and alignment established by the caller.
use anyhow::{Error, Result};
use digest::hash_bytes;
use node_artifacts::{IndexedArtifactContentSerde, IndexedArtifactSerde, NodeMetadata};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::mem::{offset_of, size_of};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Signature = [u64; 9];

pub struct Upload {
    hvs: Value,
    a: Vec<Signature>,
    b: Vec<Signature>,
}

pub struct Indexed<T> {
    pub hyperliquid_index: u64,
    pub m: T,
}

// Adapt the repository's MIT RE-008-i3916-indexed-node-metadata reader.
impl<'de> Deserialize<'de> for Indexed<NodeMetadata> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let IndexedArtifactSerde {
            hyperliquid_index,
            c,
        } = IndexedArtifactSerde::deserialize(d)?;
        match c {
            IndexedArtifactContentSerde::NodeMetadata(m) => Ok(Self {
                hyperliquid_index,
                m,
            }),
            _ => Err(D::Error::custom("invalid content")),
        }
    }
}

// Neither predicate has a production implementation here. The static library
// intentionally leaves both references unresolved.
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn check_a(chain: u8, a: &[Signature], digest: blake3::Hash) -> bool;
    safe fn check_b(chain: u8, b: &[Signature], digest: blake3::Hash) -> bool;
}

#[inline(never)]
pub fn resolve<T>(input: &Upload, chain: u8, expected: Option<u64>) -> Result<Indexed<T>>
where
    Indexed<T>: DeserializeOwned,
{
    let hash = hash_bytes(&serde_json::to_vec(&input.hvs)?);
    if !check_a(chain, &input.a, hash) {
        return Err(Error::msg("invalid signatures (a)"));
    }
    if !check_b(chain, &input.b, hash) {
        return Err(Error::msg("invalid signatures (b)"));
    }
    let decoded = serde_json::from_value::<Indexed<T>>(input.hvs.clone())?;
    if let Some(required) = expected {
        if decoded.hyperliquid_index != required {
            return Err(Error::msg(format!(
                "invalid index: {} != {}",
                decoded.hyperliquid_index, required
            )));
        }
    }
    Ok(decoded)
}

const _: () = {
    assert!(size_of::<Upload>() == 120);
    assert!(offset_of!(Upload, a) == 0);
    assert!(offset_of!(Upload, b) == 24);
    assert!(offset_of!(Upload, hvs) == 48);
    assert!(size_of::<Signature>() == 72);
    assert!(size_of::<Result<Indexed<NodeMetadata>>>() == 56);
    assert!(offset_of!(Indexed<NodeMetadata>, hyperliquid_index) == 0);
    assert!(offset_of!(Indexed<NodeMetadata>, m) == 8);
    assert!(offset_of!(NodeMetadata, hv) == 32);
};

// Retain individually callable instances of shared helpers in this small probe.
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub fn keep() {
    use std::hint::black_box;
    black_box(
        resolve::<NodeMetadata> as fn(&Upload, u8, Option<u64>) -> Result<Indexed<NodeMetadata>>,
    );
    black_box(Error::msg::<&str> as fn(&'static str) -> Error);
    black_box(Vec::<Value>::clone as fn(&Vec<Value>) -> Vec<Value>);
    black_box(
        Indexed::<NodeMetadata>::deserialize::<Value>
            as fn(Value) -> serde_json::Result<Indexed<NodeMetadata>>,
    );
    black_box(
        IndexedArtifactSerde::deserialize::<Value>
            as fn(Value) -> serde_json::Result<IndexedArtifactSerde>,
    );
}

#[cfg(test)]
mod cases;
#[cfg(test)]
use cases::{check_a, check_b};
