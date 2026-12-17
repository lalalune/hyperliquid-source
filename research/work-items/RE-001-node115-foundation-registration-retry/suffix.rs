use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[cfg(not(split))]
use crate::generator;

#[inline(always)]
fn hash(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[inline(never)]
pub fn fresh_suffix() -> u64 {
    let name = generator::fresh_name();
    hash(format!("{name:?}"))
}
