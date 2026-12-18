//! Standalone comparison harness for the owned display-name storage module.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
pub type Address = [u8; 20];
#[path = "../../../src/node115-display-name-state/upsert.rs"]
pub mod upsert;
