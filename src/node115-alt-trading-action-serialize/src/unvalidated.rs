//! Wrappers the target names around input that is checked only after decoding.
use serde::Serialize;

/// Collection from outside whose limits are checked after decoding.
#[derive(Serialize)]
pub struct UnvalidatedCollection<T>(pub T);

/// Value from outside that is checked after decoding.
#[derive(Serialize)]
pub struct Unvalidated<T>(pub T);
