//! Number types that are written with both formatters, in a module apart from the records.
use serde::Serialize;

#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Wei(pub u64);
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Ntl(pub u64);
#[derive(Serialize, Clone, Copy, PartialEq)]
pub struct Factor(pub std::num::NonZeroU32);
#[derive(Serialize, Clone, Copy, PartialEq)]
pub struct Table(pub u32);
impl Default for Table { fn default() -> Self { Table(20) } }
