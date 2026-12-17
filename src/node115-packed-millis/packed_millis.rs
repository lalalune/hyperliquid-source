//! Packed timestamp conversion and its #115 gas auction restart caller.
// Keep the standalone conversion source replayable by RE-014.
#[path = "lib.rs"]
mod conversion;
pub use conversion::{convert, Milliseconds};
pub mod restart;
