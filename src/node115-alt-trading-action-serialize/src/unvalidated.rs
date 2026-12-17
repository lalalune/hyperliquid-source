//! Wrappers the target names around input that is checked only after decoding.
use crate::types::{L1Map, Text};
use serde::Serialize;

/// Collection from outside whose limits are checked after decoding.
#[derive(Serialize)]
pub struct UnvalidatedCollection<T>(pub T);

/// Value from outside that is checked after decoding.
#[derive(Serialize)]
pub struct Unvalidated<T>(pub T);

#[derive(Serialize)]
pub struct UnvalidatedString(pub UnvalidatedCollection<Text>);

#[derive(Serialize)]
pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);

#[derive(Serialize)]
#[serde(bound = "K: Serialize, V: Serialize")]
pub struct UnvalidatedMap<K, V>(pub UnvalidatedCollection<L1Map<K, V>>);
