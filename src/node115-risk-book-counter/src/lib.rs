#![forbid(unsafe_code)]

#[path = "main.rs"]
mod implementation;
pub use implementation::*;
pub mod pair;
