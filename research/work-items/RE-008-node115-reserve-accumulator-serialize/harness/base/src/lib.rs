//! Quantity wrappers. Defining them in the record crate gives the same bodies, so their home crate is unknown.
#![forbid(unsafe_code)]
use serde::Serialize;

#[derive(Serialize, Clone, Copy)]
pub struct Units(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Notional(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Seconds(pub f64);
