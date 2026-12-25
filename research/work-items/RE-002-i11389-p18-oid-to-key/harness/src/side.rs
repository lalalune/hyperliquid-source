//! Value newtypes kept in a module of their own (a different codegen unit from `types`).
use serde::Serialize;
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key64(pub u64);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Q64(pub u64);
