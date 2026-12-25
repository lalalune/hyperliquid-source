//! Other users of the same instances. Not compared.
use crate::check::{Indexed, NodeArtifact};
use serde_json::Value;

#[inline(never)]
pub fn text(value: &Value) -> Option<Vec<u8>> { serde_json::to_vec(value).ok() }
#[inline(never)]
pub fn copies(value: &Value) -> (Value, Value) { (value.clone(), value.clone()) }
#[inline(never)]
pub fn read(value: Value) -> Option<node_artifacts::IndexedArtifactSerde> { serde_json::from_value(value).ok() }
#[inline(never)]
pub fn release(artifact: Indexed<NodeArtifact>) -> u64 { artifact.index }
