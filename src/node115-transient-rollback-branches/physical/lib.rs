//! Node #115 transient inner table operations.
#![no_std]
#![forbid(unsafe_code)]
mod remove;
pub use remove::{Lanes, Slots, remove_hashed};
