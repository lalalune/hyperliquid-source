//! Wrappers around input that is checked only after decoding.
use serde::Serialize;

#[derive(Serialize)]
pub struct UnvalidatedCollection<T>(pub T);

#[derive(Serialize)]
pub struct Unvalidated<T>(pub T);

#[derive(Serialize)]
pub struct UnvalidatedString(pub UnvalidatedCollection<String>);

#[derive(Serialize)]
pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);
