//! Compile-only integration of the new module; the existing crate root is pinned.
#![no_std]
extern crate alloc;
#[path = "../../../src/node115-bridge-word-flatten/src/token_shape.rs"]
pub mod token_shape;
