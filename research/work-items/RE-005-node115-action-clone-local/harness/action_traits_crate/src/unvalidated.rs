//! Wrappers the target names around input that is checked only after decoding.
use crate::types::L1Map;
use serde::Serialize;

/// Collection from outside whose limits are checked after decoding.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct UnvalidatedCollection<T>(pub T);

/// Value from outside that is checked after decoding.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Unvalidated<T>(pub T);

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct UnvalidatedString(pub UnvalidatedCollection<String>);

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(bound = "K: Serialize, V: Serialize")]
pub struct UnvalidatedMap<K, V>(pub UnvalidatedCollection<L1Map<K, V>>);
