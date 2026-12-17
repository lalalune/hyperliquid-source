//! Wrappers the target names around input that is checked only after decoding.
use crate::types::L1Map;
use serde::Deserialize;

/// Collection from outside whose limits are checked after decoding.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct UnvalidatedCollection<T>(pub T);

/// Value from outside that is checked after decoding.
#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct Unvalidated<T>(pub T);

#[derive(Deserialize)]
pub struct UnvalidatedString(pub UnvalidatedCollection<String>);

#[derive(Deserialize)]
pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);

#[derive(Deserialize)]
#[serde(bound(deserialize = "K: serde::Deserialize<'de> + Ord, V: serde::Deserialize<'de>"))]
pub struct UnvalidatedMap<K, V>(pub UnvalidatedCollection<L1Map<K, V>>);
