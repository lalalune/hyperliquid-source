//! A signed size and an enum with struct variants.
use crate::numbers::*;
use serde::Serialize;

#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Size(pub i64);
#[derive(Serialize)]
pub enum Other { Abc { a: u64, b: Size, c: Factor }, Defg(Size), H { u: Size } }
